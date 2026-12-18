use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use libcrux_ml_kem::mlkem768::incremental;
use rand::{rngs::SysRng, TryRng};
use reed_solomon_erasure::galois_8::ReedSolomon;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::{self, Read};

const PROTOCOL: &str = "QORVEX-MLKEM-BRAID-1";
const PROTOCOL_INFO: &[u8] = b"QORVEX_MLKEM_BRAID_1_MLKEM768_SHA-256";
const CHUNK_SIZE: usize = 64;
const FRAME_HEADER: usize = 32;
const MAX_CHUNKS: usize = 128;
const HEADER_LEN: usize = 96;
const EK_LEN: usize = 1152;
const CT1_LEN: usize = 960;
const CT2_WITH_MAC_LEN: usize = 160;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Message {
    v: u8,
    protocol: String,
    epoch: u64,
    kind: String,
    data: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct Authenticator {
    root_key: String,
    mac_key: String,
}

impl Authenticator {
    fn new(initial_secret: &[u8], epoch: u64) -> Result<Self> {
        let mut auth = Self {
            root_key: b64(&[0u8; 32]),
            mac_key: b64(&[0u8; 32]),
        };
        auth.update(epoch, initial_secret)?;
        Ok(auth)
    }

    fn update(&mut self, epoch: u64, update_key: &[u8]) -> Result<()> {
        let root = unb64(&self.root_key)?;
        let info = [
            PROTOCOL_INFO,
            b":Authenticator Update",
            &epoch.to_be_bytes(),
        ]
        .concat();
        let ikm = [root.as_slice(), update_key].concat();
        let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), &ikm);
        let mut out = [0u8; 64];
        hk.expand(&info, &mut out)
            .map_err(|_| anyhow!("authenticator KDF failed"))?;
        self.root_key = b64(&out[..32]);
        self.mac_key = b64(&out[32..]);
        Ok(())
    }

    fn mac(&self, label: &[u8], epoch: u64, data: &[u8]) -> Result<Vec<u8>> {
        let key = unb64(&self.mac_key)?;
        let input = [PROTOCOL_INFO, label, &epoch.to_be_bytes(), data].concat();
        let mut mac = HmacSha256::new_from_slice(&key)
            .map_err(|_| anyhow!("invalid authenticator key"))?;
        mac.update(&input);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    fn mac_header(&self, epoch: u64, header: &[u8]) -> Result<Vec<u8>> {
        self.mac(b":ekheader", epoch, header)
    }

    fn mac_ciphertext(&self, epoch: u64, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.mac(b":ciphertext", epoch, ciphertext)
    }

    fn verify_header(&self, epoch: u64, header: &[u8], expected: &[u8]) -> Result<()> {
        let key = unb64(&self.mac_key)?;
        let mut mac = HmacSha256::new_from_slice(&key)
            .map_err(|_| anyhow!("invalid authenticator key"))?;
        let input = [PROTOCOL_INFO, b":ekheader", &epoch.to_be_bytes(), header].concat();
        mac.update(&input);
        mac.verify_slice(expected)
            .map_err(|_| anyhow!("Braid header authentication failed"))
    }

    fn verify_ciphertext(&self, epoch: u64, ciphertext: &[u8], expected: &[u8]) -> Result<()> {
        let key = unb64(&self.mac_key)?;
        let mut mac = HmacSha256::new_from_slice(&key)
            .map_err(|_| anyhow!("invalid authenticator key"))?;
        let input = [PROTOCOL_INFO, b":ciphertext", &epoch.to_be_bytes(), ciphertext].concat();
        mac.update(&input);
        mac.verify_slice(expected)
            .map_err(|_| anyhow!("Braid ciphertext authentication failed"))
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct Encoder {
    payload_len: usize,
    data_shards: usize,
    parity_shards: usize,
    shards: Vec<String>,
    cursor: usize,
}

impl Encoder {
    fn new(payload: &[u8]) -> Result<Self> {
        if payload.is_empty() || payload.len() > EK_LEN {
            bail!("invalid Braid transfer length");
        }
        let data_shards = payload.len().div_ceil(CHUNK_SIZE);
        let parity_shards = data_shards.div_ceil(2);
        let total = data_shards + parity_shards;
        if total > MAX_CHUNKS {
            bail!("Braid transfer has too many chunks");
        }

        let mut shards = vec![vec![0u8; CHUNK_SIZE]; total];
        for (index, byte) in payload.iter().enumerate() {
            shards[index / CHUNK_SIZE][index % CHUNK_SIZE] = *byte;
        }
        ReedSolomon::new(data_shards, parity_shards)?
            .encode(&mut shards)
            .context("Reed-Solomon encoding failed")?;

        let mut random_id = [0u8; 16];
        fill_random(&mut random_id)?;
        let encoded_shards = shards
            .iter()
            .enumerate()
            .map(|(index, shard)| {
                let mut frame = Vec::with_capacity(FRAME_HEADER + CHUNK_SIZE);
                frame.extend_from_slice(b"QVB1");
                frame.extend_from_slice(&random_id);
                frame.extend_from_slice(&(data_shards as u16).to_be_bytes());
                frame.extend_from_slice(&(parity_shards as u16).to_be_bytes());
                frame.extend_from_slice(&(index as u16).to_be_bytes());
                frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                frame.extend_from_slice(&(CHUNK_SIZE as u16).to_be_bytes());
                frame.extend_from_slice(shard);
                b64(&frame)
            })
            .collect();

        Ok(Self {
            payload_len: payload.len(),
            data_shards,
            parity_shards,
            shards: encoded_shards,
            cursor: 0,
        })
    }

    fn next(&mut self) -> Result<String> {
        if self.shards.is_empty() {
            bail!("empty Braid encoder");
        }
        let value = self.shards[self.cursor].clone();
        self.cursor = (self.cursor + 1) % self.shards.len();
        Ok(value)
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct Decoder {
    expected_len: usize,
    transfer_id: Option<String>,
    data_shards: usize,
    parity_shards: usize,
    shards: Vec<Option<String>>,
}

impl Decoder {
    fn new(expected_len: usize) -> Self {
        Self {
            expected_len,
            transfer_id: None,
            data_shards: 0,
            parity_shards: 0,
            shards: Vec::new(),
        }
    }

    fn add(&mut self, encoded: &str) -> Result<Option<Vec<u8>>> {
        if encoded.len() > 512 {
            bail!("Braid chunk exceeds the size limit");
        }
        let frame = URL_SAFE_NO_PAD
            .decode(encoded)
            .context("invalid Braid chunk base64")?;
        if frame.len() != FRAME_HEADER + CHUNK_SIZE || &frame[..4] != b"QVB1" {
            bail!("invalid Braid chunk frame");
        }

        let transfer_id = b64(&frame[4..20]);
        let data_shards = u16::from_be_bytes([frame[20], frame[21]]) as usize;
        let parity_shards = u16::from_be_bytes([frame[22], frame[23]]) as usize;
        let index = u16::from_be_bytes([frame[24], frame[25]]) as usize;
        let payload_len = u32::from_be_bytes(frame[26..30].try_into()?) as usize;
        let shard_len = u16::from_be_bytes([frame[30], frame[31]]) as usize;

        let expected_data = self.expected_len.div_ceil(CHUNK_SIZE);
        let expected_parity = expected_data.div_ceil(2);
        if payload_len != self.expected_len
            || shard_len != CHUNK_SIZE
            || data_shards != expected_data
            || parity_shards != expected_parity
            || data_shards == 0
            || data_shards + parity_shards > MAX_CHUNKS
            || index >= data_shards + parity_shards
        {
            bail!("Braid chunk parameters do not match the expected transfer");
        }
        if let Some(existing) = &self.transfer_id {
            if existing != &transfer_id {
                bail!("mixed Braid transfer identifiers");
            }
        } else {
            self.transfer_id = Some(transfer_id);
            self.data_shards = data_shards;
            self.parity_shards = parity_shards;
            self.shards = vec![None; data_shards + parity_shards];
        }

        let encoded_shard = b64(&frame[FRAME_HEADER..]);
        match &self.shards[index] {
            Some(previous) if previous != &encoded_shard => {
                bail!("conflicting duplicate Braid chunk");
            }
            Some(_) => {}
            None => self.shards[index] = Some(encoded_shard),
        }

        let present = self.shards.iter().filter(|chunk| chunk.is_some()).count();
        if present < self.data_shards {
            return Ok(None);
        }

        let mut shards: Vec<Option<Vec<u8>>> = self
            .shards
            .iter()
            .map(|chunk| chunk.as_ref().map(|value| unb64(value)).transpose())
            .collect::<Result<_>>()?;
        ReedSolomon::new(self.data_shards, self.parity_shards)?
            .reconstruct(&mut shards)
            .context("Braid erasure reconstruction failed")?;

        let mut payload = Vec::with_capacity(self.data_shards * CHUNK_SIZE);
        for shard in shards.iter().take(self.data_shards) {
            payload.extend_from_slice(shard.as_ref().ok_or_else(|| anyhow!("missing data shard"))?);
        }
        if payload[self.expected_len..].iter().any(|byte| *byte != 0) {
            bail!("non-zero padding in reconstructed Braid transfer");
        }
        payload.truncate(self.expected_len);
        Ok(Some(payload))
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(tag = "phase", content = "data")]
enum Phase {
    KeysUnsampled,
    KeysSampled {
        dk: String,
        ek_seed: String,
        hek: String,
        ek_vector: String,
        header_encoder: Encoder,
    },
    HeaderSent {
        dk: String,
        ek_seed: String,
        hek: String,
        ek_vector: String,
        ct1_decoder: Decoder,
        ek_encoder: Encoder,
    },
    Ct1Received {
        dk: String,
        ct1: String,
        ek_encoder: Encoder,
    },
    EkSentCt1Received {
        dk: String,
        ct1: String,
        ct2_decoder: Decoder,
    },
    NoHeaderReceived {
        header_decoder: Decoder,
    },
    HeaderReceived {
        ek_seed: String,
        hek: String,
        ek_decoder: Decoder,
    },
    Ct1Sampled {
        encaps_state: String,
        ct1: String,
        ek_seed: String,
        hek: String,
        ct1_encoder: Encoder,
        ek_decoder: Decoder,
        ack_seen: bool,
    },
    EkReceivedCt1Sampled {
        encaps_state: String,
        ct1: String,
        ek_seed: String,
        hek: String,
        ek_vector: String,
        ct1_encoder: Encoder,
    },
    Ct1Acknowledged {
        encaps_state: String,
        ct1: String,
        ek_seed: String,
        hek: String,
        ek_decoder: Decoder,
    },
    Ct2Sampled {
        ct2_encoder: Encoder,
    },
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct State {
    version: u8,
    epoch: u64,
    auth: Authenticator,
    phase: Phase,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    operation: String,
    #[serde(default)]
    state: Option<State>,
    #[serde(default)]
    shared_secret: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    message: Option<Message>,
}

#[derive(Debug, Serialize)]
struct Response {
    state: State,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<Message>,
    epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
}

fn b64(value: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(value)
}

fn unb64(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value).context("invalid base64url")
}

fn fill_random(output: &mut [u8]) -> Result<()> {
    let mut rng = SysRng;
    rng.try_fill_bytes(output)
        .map_err(|_| anyhow!("operating system random generator failed"))
}

fn bytes_array<const N: usize>(value: &[u8], label: &str) -> Result<[u8; N]> {
    value
        .try_into()
        .map_err(|_| anyhow!("{label} has an invalid length"))
}

fn kdf_ok(shared_secret: &[u8], epoch: u64) -> Result<Vec<u8>> {
    if shared_secret.len() != 32 {
        bail!("ML-KEM shared secret has an invalid length");
    }
    let info = [PROTOCOL_INFO, b":SCKA Key", &epoch.to_be_bytes()].concat();
    let hk = Hkdf::<Sha256>::new(Some(&[0u8; 32]), shared_secret);
    let mut output = [0u8; 32];
    hk.expand(&info, &mut output)
        .map_err(|_| anyhow!("SCKA key derivation failed"))?;
    Ok(output.to_vec())
}

fn message(epoch: u64, kind: &str, data: Option<String>) -> Message {
    Message {
        v: 1,
        protocol: PROTOCOL.to_string(),
        epoch,
        kind: kind.to_string(),
        data,
    }
}

fn initial_state(shared_secret: &[u8], role: &str) -> Result<State> {
    if shared_secret.len() != 32 {
        bail!("Braid initial shared secret must be exactly 32 bytes");
    }
    let auth = Authenticator::new(shared_secret, 1)?;
    let phase = match role {
        "A2B" => Phase::KeysUnsampled,
        "B2A" => Phase::NoHeaderReceived {
            header_decoder: Decoder::new(HEADER_LEN),
        },
        _ => bail!("Braid role must be A2B or B2A"),
    };
    Ok(State {
        version: 1,
        epoch: 1,
        auth,
        phase,
    })
}

fn emit(state: State, kind: &str, data: Option<String>, key: Option<Vec<u8>>) -> Result<(State, Message, u64, Option<Vec<u8>>)> {
    let epoch = state.epoch.checked_sub(1).ok_or_else(|| anyhow!("invalid Braid epoch"))?;
    Ok((state.clone(), message(state.epoch, kind, data), epoch, key))
}

fn do_send(mut state: State) -> Result<(State, Message, u64, Option<Vec<u8>>)> {
    let phase = state.phase.clone();
    match phase {
        Phase::KeysUnsampled => {
            let mut seed = [0u8; 64];
            fill_random(&mut seed)?;
            let key_pair = incremental::KeyPairCompressedBytes::from_seed(seed);
            let pk1 = key_pair.pk1().to_vec();
            let ek_vector = key_pair.pk2().to_vec();
            let dk = key_pair.sk().to_vec();
            if pk1.len() != 64 || ek_vector.len() != EK_LEN || dk.len() != 2400 {
                bail!("ML-KEM incremental key generation returned unexpected sizes");
            }
            let mac = state.auth.mac_header(state.epoch, &pk1)?;
            let payload = [pk1.as_slice(), mac.as_slice()].concat();
            let header_encoder = Encoder::new(&payload)?;
            state.phase = Phase::KeysSampled {
                dk: b64(&dk),
                ek_seed: b64(&pk1[..32]),
                hek: b64(&pk1[32..]),
                ek_vector: b64(&ek_vector),
                header_encoder,
            };
            do_send(state)
        }
        Phase::KeysSampled { dk, ek_seed, hek, ek_vector, mut header_encoder } => {
            let chunk = header_encoder.next()?;
            state.phase = Phase::KeysSampled { dk, ek_seed, hek, ek_vector, header_encoder };
            emit(state, "Hdr", Some(chunk), None)
        }
        Phase::HeaderSent { dk, ek_seed, hek, ek_vector, ct1_decoder, mut ek_encoder } => {
            let chunk = ek_encoder.next()?;
            state.phase = Phase::HeaderSent { dk, ek_seed, hek, ek_vector, ct1_decoder, ek_encoder };
            emit(state, "Ek", Some(chunk), None)
        }
        Phase::Ct1Received { dk, ct1, mut ek_encoder } => {
            let chunk = ek_encoder.next()?;
            state.phase = Phase::Ct1Received { dk, ct1, ek_encoder };
            emit(state, "EkCt1Ack", Some(chunk), None)
        }
        Phase::EkSentCt1Received { dk, ct1, ct2_decoder } => {
            state.phase = Phase::EkSentCt1Received { dk, ct1, ct2_decoder };
            emit(state, "None", None, None)
        }
        Phase::NoHeaderReceived { header_decoder } => {
            state.phase = Phase::NoHeaderReceived { header_decoder };
            emit(state, "None", None, None)
        }
        Phase::HeaderReceived { ek_seed, hek, ek_decoder } => {
            let seed = unb64(&ek_seed)?;
            let hash = unb64(&hek)?;
            let pk1 = [seed.as_slice(), hash.as_slice()].concat();
            let mut random = [0u8; 32];
            fill_random(&mut random)?;
            let mut encaps_state = vec![0u8; incremental::encaps_state_len()];
            let mut shared_secret = vec![0u8; incremental::shared_secret_size()];
            let ct1_result = incremental::encapsulate1(
                &pk1,
                random,
                &mut encaps_state,
                &mut shared_secret,
            )
            .map_err(|_| anyhow!("ML-KEM incremental Encaps1 failed"))?;
            let ct1 = ct1_result.value.to_vec();
            let output_key = kdf_ok(&shared_secret, state.epoch)?;
            state.auth.update(state.epoch, &output_key)?;
            let ct1_encoder = Encoder::new(&ct1)?;
            let mut first_encoder = ct1_encoder.clone();
            let chunk = first_encoder.next()?;
            state.phase = Phase::Ct1Sampled {
                encaps_state: b64(&encaps_state),
                ct1: b64(&ct1),
                ek_seed,
                hek,
                ct1_encoder,
                ek_decoder,
                ack_seen: false,
            };
            emit(state, "Ct1", Some(chunk), Some(output_key))
        }
        Phase::Ct1Sampled { encaps_state, ct1, ek_seed, hek, mut ct1_encoder, ek_decoder, ack_seen } => {
            let chunk = ct1_encoder.next()?;
            state.phase = Phase::Ct1Sampled { encaps_state, ct1, ek_seed, hek, ct1_encoder, ek_decoder, ack_seen };
            emit(state, "Ct1", Some(chunk), None)
        }
        Phase::EkReceivedCt1Sampled { encaps_state, ct1, ek_seed, hek, ek_vector, mut ct1_encoder } => {
            let chunk = ct1_encoder.next()?;
            state.phase = Phase::EkReceivedCt1Sampled { encaps_state, ct1, ek_seed, hek, ek_vector, ct1_encoder };
            emit(state, "Ct1", Some(chunk), None)
        }
        Phase::Ct1Acknowledged { encaps_state, ct1, ek_seed, hek, ek_decoder } => {
            state.phase = Phase::Ct1Acknowledged { encaps_state, ct1, ek_seed, hek, ek_decoder };
            emit(state, "None", None, None)
        }
        Phase::Ct2Sampled { mut ct2_encoder } => {
            let chunk = ct2_encoder.next()?;
            state.phase = Phase::Ct2Sampled { ct2_encoder };
            emit(state, "Ct2", Some(chunk), None)
        }
    }
}

fn validate_message(msg: &Message) -> Result<()> {
    if msg.v != 1 || msg.protocol != PROTOCOL {
        bail!("unsupported Braid message protocol");
    }
    if msg.epoch == 0 {
        bail!("invalid Braid message epoch");
    }
    match msg.kind.as_str() {
        "None" | "Ct1Ack" if msg.data.is_none() => Ok(()),
        "Hdr" | "Ek" | "EkCt1Ack" | "Ct1" | "Ct2" if msg.data.is_some() => Ok(()),
        _ => bail!("invalid Braid message kind or data"),
    }
}

fn complete_encapsulation(
    state: &mut State,
    encaps_state: String,
    ct1: String,
    ek_seed: String,
    hek: String,
    ek_vector: Vec<u8>,
) -> Result<()> {
    let state_bytes = unb64(&encaps_state)?;
    let ek_seed_bytes = unb64(&ek_seed)?;
    let hek_bytes = unb64(&hek)?;
    let pk1 = [ek_seed_bytes.as_slice(), hek_bytes.as_slice()].concat();
    incremental::validate_pk_bytes(&pk1, &ek_vector)
        .map_err(|_| anyhow!("ML-KEM incremental public key validation failed"))?;

    let state_array = bytes_array::<2080>(&state_bytes, "ML-KEM encapsulation state")?;
    let vector_array = bytes_array::<1152>(&ek_vector, "ML-KEM encapsulation key vector")?;
    let ct2_result = incremental::encapsulate2(&state_array, &vector_array)
        .map_err(|_| anyhow!("ML-KEM incremental Encaps2 failed"))?;
    let ct2 = ct2_result.value.to_vec();
    let ct1_bytes = unb64(&ct1)?;
    let mac_input = [ct1_bytes.as_slice(), ct2.as_slice()].concat();
    let mac = state.auth.mac_ciphertext(state.epoch, &mac_input)?;
    let payload = [ct2.as_slice(), mac.as_slice()].concat();
    state.phase = Phase::Ct2Sampled {
        ct2_encoder: Encoder::new(&payload)?,
    };
    Ok(())
}

fn finish_decapsulation(
    state: &mut State,
    dk: String,
    ct1: String,
    payload: Vec<u8>,
) -> Result<Option<Vec<u8>>> {
    if payload.len() != CT2_WITH_MAC_LEN {
        bail!("invalid ML-KEM CT2 payload size");
    }
    let ct2 = &payload[..128];
    let mac = &payload[128..];
    let dk_bytes = unb64(&dk)?;
    let dk_array = bytes_array::<2400>(&dk_bytes, "ML-KEM decapsulation key")?;
    let ct1_bytes = unb64(&ct1)?;
    let ct1_array = bytes_array::<960>(&ct1_bytes, "ML-KEM CT1")?;
    let ct2_array = bytes_array::<128>(ct2, "ML-KEM CT2")?;
    let ct1_obj = incremental::Ciphertext1 { value: ct1_array };
    let ct2_obj = incremental::Ciphertext2 { value: ct2_array };
    let shared_secret = incremental::decapsulate_compressed_key(&dk_array, &ct1_obj, &ct2_obj)
        .to_vec();
    let output_key = kdf_ok(&shared_secret, state.epoch)?;
    state.auth.update(state.epoch, &output_key)?;
    let mac_input = [ct1_bytes.as_slice(), ct2].concat();
    state.auth.verify_ciphertext(state.epoch, &mac_input, mac)?;
    state.epoch = state.epoch.checked_add(1).ok_or_else(|| anyhow!("Braid epoch overflow"))?;
    state.phase = Phase::NoHeaderReceived {
        header_decoder: Decoder::new(HEADER_LEN),
    };
    Ok(Some(output_key))
}

fn do_receive(mut state: State, msg: Message) -> Result<(State, u64, Option<Vec<u8>>)> {
    validate_message(&msg)?;
    if msg.epoch < state.epoch {
        // A delayed message still belongs to its original outer SPQR epoch.
        // Keep current SCKA state unchanged; the outer ratchet decides whether
        // the corresponding retained message chain is still available.
        let original_outer_epoch = msg
            .epoch
            .checked_sub(1)
            .ok_or_else(|| anyhow!("invalid stale Braid message epoch"))?;
        return Ok((state.clone(), original_outer_epoch, None));
    }
    if msg.epoch > state.epoch {
        if matches!(state.phase, Phase::Ct2Sampled { .. }) && msg.epoch == state.epoch + 1 {
            state.epoch = msg.epoch;
            state.phase = Phase::KeysUnsampled;
            return Ok((state.clone(), state.epoch - 1, None));
        }
        bail!("unexpected future Braid epoch");
    }

    let receiving_epoch = state.epoch - 1;
    let mut output_key = None;
    match state.phase.clone() {
        Phase::KeysUnsampled => {}
        Phase::KeysSampled { dk, ek_seed, hek, ek_vector, header_encoder } => {
            if msg.kind == "Ct1" {
                let mut decoder = Decoder::new(CT1_LEN);
                if let Some(data) = msg.data.as_deref() {
                    if let Some(ct1) = decoder.add(data)? {
                        state.phase = Phase::Ct1Received {
                            dk,
                            ct1: b64(&ct1),
                            ek_encoder: Encoder::new(&unb64(&ek_vector)?)?,
                        };
                    } else {
                        state.phase = Phase::HeaderSent {
                            dk,
                            ek_seed,
                            hek,
                            ek_vector: ek_vector.clone(),
                            ct1_decoder: decoder,
                            ek_encoder: Encoder::new(&unb64(&ek_vector)?)?,
                        };
                    }
                }
            } else {
                state.phase = Phase::KeysSampled { dk, ek_seed, hek, ek_vector, header_encoder };
            }
        }
        Phase::HeaderSent { dk, ek_seed, hek, ek_vector, mut ct1_decoder, ek_encoder } => {
            if msg.kind == "Ct1" {
                if let Some(data) = msg.data.as_deref() {
                    if let Some(ct1) = ct1_decoder.add(data)? {
                        state.phase = Phase::Ct1Received {
                            dk,
                            ct1: b64(&ct1),
                            ek_encoder,
                        };
                    } else {
                        state.phase = Phase::HeaderSent { dk, ek_seed, hek, ek_vector, ct1_decoder, ek_encoder };
                    }
                }
            } else {
                state.phase = Phase::HeaderSent { dk, ek_seed, hek, ek_vector, ct1_decoder, ek_encoder };
            }
        }
        Phase::Ct1Received { dk, ct1, ek_encoder } => {
            if msg.kind == "Ct2" {
                let mut decoder = Decoder::new(CT2_WITH_MAC_LEN);
                if let Some(data) = msg.data.as_deref() {
                    if let Some(payload) = decoder.add(data)? {
                        output_key = finish_decapsulation(&mut state, dk, ct1, payload)?;
                    } else {
                        state.phase = Phase::EkSentCt1Received { dk, ct1, ct2_decoder: decoder };
                    }
                }
            } else {
                state.phase = Phase::Ct1Received { dk, ct1, ek_encoder };
            }
        }
        Phase::EkSentCt1Received { dk, ct1, mut ct2_decoder } => {
            if msg.kind == "Ct2" {
                if let Some(data) = msg.data.as_deref() {
                    if let Some(payload) = ct2_decoder.add(data)? {
                        output_key = finish_decapsulation(&mut state, dk, ct1, payload)?;
                    } else {
                        state.phase = Phase::EkSentCt1Received { dk, ct1, ct2_decoder };
                    }
                } else {
                    state.phase = Phase::EkSentCt1Received { dk, ct1, ct2_decoder };
                }
            } else {
                state.phase = Phase::EkSentCt1Received { dk, ct1, ct2_decoder };
            }
        }
        Phase::NoHeaderReceived { mut header_decoder } => {
            if msg.kind == "Hdr" {
                if let Some(data) = msg.data.as_deref() {
                    if let Some(payload) = header_decoder.add(data)? {
                        if payload.len() != HEADER_LEN {
                            bail!("invalid Braid header size");
                        }
                        let header = &payload[..64];
                        let mac = &payload[64..];
                        state.auth.verify_header(state.epoch, header, mac)?;
                        state.phase = Phase::HeaderReceived {
                            ek_seed: b64(&header[..32]),
                            hek: b64(&header[32..]),
                            ek_decoder: Decoder::new(EK_LEN),
                        };
                    } else {
                        state.phase = Phase::NoHeaderReceived { header_decoder };
                    }
                }
            } else {
                state.phase = Phase::NoHeaderReceived { header_decoder };
            }
        }
        Phase::HeaderReceived { ek_seed, hek, ek_decoder } => {
            state.phase = Phase::HeaderReceived { ek_seed, hek, ek_decoder };
        }
        Phase::Ct1Sampled { encaps_state, ct1, ek_seed, hek, ct1_encoder, mut ek_decoder, mut ack_seen } => {
            if msg.kind == "Ek" || msg.kind == "EkCt1Ack" {
                ack_seen |= msg.kind == "EkCt1Ack";
                let mut complete = None;
                if let Some(data) = msg.data.as_deref() {
                    complete = ek_decoder.add(data)?;
                }
                if let Some(ek_vector) = complete {
                    if ack_seen {
                        complete_encapsulation(&mut state, encaps_state, ct1, ek_seed, hek, ek_vector)?;
                    } else {
                        state.phase = Phase::EkReceivedCt1Sampled {
                            encaps_state, ct1, ek_seed, hek, ek_vector: b64(&ek_vector), ct1_encoder,
                        };
                    }
                } else if ack_seen {
                    state.phase = Phase::Ct1Acknowledged { encaps_state, ct1, ek_seed, hek, ek_decoder };
                } else {
                    state.phase = Phase::Ct1Sampled { encaps_state, ct1, ek_seed, hek, ct1_encoder, ek_decoder, ack_seen };
                }
            } else {
                state.phase = Phase::Ct1Sampled { encaps_state, ct1, ek_seed, hek, ct1_encoder, ek_decoder, ack_seen };
            }
        }
        Phase::EkReceivedCt1Sampled { encaps_state, ct1, ek_seed, hek, ek_vector, ct1_encoder } => {
            if msg.kind == "EkCt1Ack" {
                complete_encapsulation(&mut state, encaps_state, ct1, ek_seed, hek, unb64(&ek_vector)?)?;
            } else {
                state.phase = Phase::EkReceivedCt1Sampled { encaps_state, ct1, ek_seed, hek, ek_vector, ct1_encoder };
            }
        }
        Phase::Ct1Acknowledged { encaps_state, ct1, ek_seed, hek, mut ek_decoder } => {
            if msg.kind == "EkCt1Ack" {
                if let Some(data) = msg.data.as_deref() {
                    if let Some(ek_vector) = ek_decoder.add(data)? {
                        complete_encapsulation(&mut state, encaps_state, ct1, ek_seed, hek, ek_vector)?;
                    } else {
                        state.phase = Phase::Ct1Acknowledged { encaps_state, ct1, ek_seed, hek, ek_decoder };
                    }
                }
            } else {
                state.phase = Phase::Ct1Acknowledged { encaps_state, ct1, ek_seed, hek, ek_decoder };
            }
        }
        Phase::Ct2Sampled { ct2_encoder } => {
            state.phase = Phase::Ct2Sampled { ct2_encoder };
        }
    }
    Ok((state, receiving_epoch, output_key))
}

fn execute(request: Request) -> Result<Response> {
    match request.operation.as_str() {
        "initialize" => {
            let shared_secret = unb64(
                request.shared_secret.as_deref().ok_or_else(|| anyhow!("missing shared_secret"))?,
            )?;
            let role = request.role.as_deref().ok_or_else(|| anyhow!("missing role"))?;
            let state = initial_state(&shared_secret, role)?;
            Ok(Response { state, message: None, epoch: 0, key: None })
        }
        "send" => {
            let state = request.state.ok_or_else(|| anyhow!("missing Braid state"))?;
            let (state, message, epoch, key) = do_send(state)?;
            Ok(Response { state, message: Some(message), epoch, key: key.map(|value| b64(&value)) })
        }
        "receive" => {
            let state = request.state.ok_or_else(|| anyhow!("missing Braid state"))?;
            let msg = request.message.ok_or_else(|| anyhow!("missing Braid message"))?;
            let (state, epoch, key) = do_receive(state, msg)?;
            Ok(Response { state, message: None, epoch, key: key.map(|value| b64(&value)) })
        }
        _ => bail!("unsupported Braid operation"),
    }
}

fn main() {
    let mut input = String::new();
    if let Err(error) = io::stdin().read_to_string(&mut input) {
        eprintln!("failed to read request: {error}");
        std::process::exit(2);
    }
    let result = (|| -> Result<Response> {
        if input.len() > 1024 * 1024 {
            bail!("request exceeds maximum size");
        }
        let request: Request = serde_json::from_str(&input).context("invalid request JSON")?;
        execute(request)
    })();

    match result {
        Ok(response) => {
            if let Ok(encoded) = serde_json::to_string(&response) {
                println!("{encoded}");
            } else {
                eprintln!("failed to encode response");
                std::process::exit(3);
            }
        }
        Err(error) => {
            let message = serde_json::json!({ "error": error.to_string() });
            println!("{message}");
            std::process::exit(1);
        }
    }
}
