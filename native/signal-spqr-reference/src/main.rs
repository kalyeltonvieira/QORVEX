// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 QORVEX contributors
use anyhow::{bail, ensure, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::json;
#[cfg(feature = "coverage-guided")]
use std::io::Read;
use std::io::{self, BufRead, Write};

const PROFILE: &str = "SIGNAL-SPQR-REFERENCE-1";
const UPSTREAM_VERSION: &str = "1.7.0";
const UPSTREAM_COMMIT: &str = "3a69df8f01179fce970693f072b710a8ab8dc6c2";
const MAX_INPUT: usize = 24 * 1024 * 1024;
const MAX_STATE: usize = 16 * 1024 * 1024;
const MAX_MESSAGE: usize = 2 * 1024 * 1024;

#[cfg(feature = "coverage-guided")]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(feature = "coverage-guided")]
static COVERAGE: [AtomicU64; 1] = [AtomicU64::new(0)];

#[cfg(feature = "coverage-guided")]
#[inline]
fn coverage_hit(id: u16) {
    if id < 64 {
        COVERAGE[0].fetch_or(1u64 << id, Ordering::Relaxed);
    }
}

#[cfg(not(feature = "coverage-guided"))]
#[inline(always)]
fn coverage_hit(_id: u16) {}

#[cfg(feature = "coverage-guided")]
fn coverage_features() -> Vec<u16> {
    let bits = COVERAGE[0].load(Ordering::Relaxed);
    (0..64)
        .filter(|id| bits & (1u64 << id) != 0)
        .map(|id| id as u16)
        .collect()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    operation: String,
    shared_secret: Option<String>,
    role: Option<String>,
    state: Option<String>,
    message: Option<String>,
}

#[derive(Debug, Serialize)]
struct Response {
    profile: &'static str,
    upstream_version: &'static str,
    upstream_commit: &'static str,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
}

fn encode(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn decode(value: &str, label: &str, max_len: usize) -> Result<Vec<u8>> {
    if value.is_empty() {
        coverage_hit(0);
        bail!("{label} must not be empty");
    }
    coverage_hit(1);
    if value.len() > max_len * 2 {
        coverage_hit(2);
        bail!("{label} exceeds encoded size limit");
    }
    let decoded = match URL_SAFE_NO_PAD.decode(value.as_bytes()) {
        Ok(decoded) => {
            coverage_hit(3);
            decoded
        }
        Err(error) => {
            coverage_hit(4);
            return Err(error).with_context(|| format!("{label} is not valid base64url"));
        }
    };
    if decoded.len() > max_len {
        coverage_hit(5);
        bail!("{label} exceeds size limit");
    }
    if encode(&decoded) != value {
        coverage_hit(6);
        bail!("{label} is not canonical base64url");
    }
    coverage_hit(7);
    Ok(decoded)
}

fn response(state: Vec<u8>, message: Option<Vec<u8>>, key: Option<Vec<u8>>) -> Response {
    Response {
        profile: PROFILE,
        upstream_version: UPSTREAM_VERSION,
        upstream_commit: UPSTREAM_COMMIT,
        state: encode(&state),
        message: message.as_deref().map(encode),
        key: key.as_deref().map(encode),
    }
}

fn process(request: Request) -> Result<Response> {
    match request.operation.as_str() {
        "initialize" => {
            coverage_hit(10);
            let secret_text = request
                .shared_secret
                .as_deref()
                .context("initialize requires shared_secret")?;
            let secret = decode(secret_text, "shared_secret", 32)?;
            ensure!(secret.len() == 32, "shared_secret must be exactly 32 bytes");
            let role = request
                .role
                .as_deref()
                .context("initialize requires role")?;
            let direction = match role {
                "A2B" => {
                    coverage_hit(14);
                    spqr::Direction::A2B
                }
                "B2A" => {
                    coverage_hit(15);
                    spqr::Direction::B2A
                }
                _ => {
                    coverage_hit(16);
                    bail!("role must be A2B or B2A")
                }
            };
            let state = match spqr::initial_state(spqr::Params {
                direction,
                version: spqr::Version::V1,
                min_version: spqr::Version::V1,
                auth_key: &secret,
                chain_params: spqr::ChainParams::default(),
            }) {
                Ok(state) => {
                    coverage_hit(20);
                    state
                }
                Err(error) => {
                    coverage_hit(21);
                    return Err(error).context("reference SPQR initialization failed");
                }
            };
            ensure!(
                !state.is_empty(),
                "reference SPQR returned an empty initial state"
            );
            Ok(response(state, None, None))
        }
        "send" => {
            coverage_hit(11);
            let state_text = request.state.as_deref().context("send requires state")?;
            let state = decode(state_text, "state", MAX_STATE)?;
            let mut rng = rand::rng();
            let sent = match spqr::send(&state, &mut rng) {
                Ok(sent) => {
                    coverage_hit(22);
                    sent
                }
                Err(error) => {
                    coverage_hit(23);
                    return Err(error).context("reference SPQR send failed");
                }
            };
            ensure!(
                !sent.state.is_empty(),
                "reference SPQR send returned an empty state"
            );
            ensure!(
                !sent.msg.is_empty(),
                "reference SPQR send returned an empty message"
            );
            if let Some(key) = &sent.key {
                ensure!(
                    key.len() == 32,
                    "reference SPQR returned a non-32-byte message key"
                );
            }
            Ok(response(sent.state, Some(sent.msg), sent.key))
        }
        "receive" => {
            coverage_hit(12);
            let state_text = request.state.as_deref().context("receive requires state")?;
            let message_text = request
                .message
                .as_deref()
                .context("receive requires message")?;
            let state = decode(state_text, "state", MAX_STATE)?;
            let message = decode(message_text, "message", MAX_MESSAGE)?;
            let received = match spqr::recv(&state, &message) {
                Ok(received) => {
                    coverage_hit(24);
                    received
                }
                Err(error) => {
                    let description = error.to_string();
                    if description.contains("message decode failed") {
                        coverage_hit(25);
                    } else if description.contains("epoch not in valid range") {
                        coverage_hit(26);
                    } else {
                        coverage_hit(27);
                    }
                    return Err(error).context("reference SPQR receive failed");
                }
            };
            ensure!(
                !received.state.is_empty(),
                "reference SPQR receive returned an empty state"
            );
            if let Some(key) = &received.key {
                ensure!(
                    key.len() == 32,
                    "reference SPQR returned a non-32-byte message key"
                );
            }
            Ok(response(received.state, None, received.key))
        }
        other => {
            coverage_hit(13);
            bail!("unsupported operation: {other}")
        }
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line: &mut Vec<u8>,
    maximum: usize,
) -> io::Result<Option<bool>> {
    line.clear();
    let capacity = maximum.saturating_add(2);
    let mut received_any = false;
    let mut oversized = false;

    loop {
        let (consumed, found_newline) = {
            let buffer = reader.fill_buf()?;
            if buffer.is_empty() {
                if !received_any {
                    coverage_hit(40);
                    return Ok(None);
                }
                break;
            }

            let consumed = buffer
                .iter()
                .position(|byte| *byte == b'\n')
                .map(|index| index + 1)
                .unwrap_or(buffer.len());

            let copy_length = consumed.min(capacity.saturating_sub(line.len()));
            line.extend_from_slice(&buffer[..copy_length]);
            if copy_length < consumed {
                oversized = true;
            }
            let found_newline = buffer[consumed - 1] == b'\n';
            if found_newline {
                coverage_hit(41);
            } else {
                coverage_hit(42);
            }
            (consumed, found_newline)
        };

        received_any = true;
        reader.consume(consumed);
        if found_newline {
            break;
        }
    }

    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.len() > maximum {
        oversized = true;
    }
    if oversized {
        coverage_hit(43);
    }
    Ok(Some(oversized))
}

fn process_line(line: &[u8]) -> Result<Response> {
    let request: Request = match serde_json::from_slice(line) {
        Ok(request) => {
            coverage_hit(30);
            request
        }
        Err(error) => {
            coverage_hit(31);
            return Err(error).context("request is not valid JSON");
        }
    };
    process(request)
}

fn run() -> Result<()> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let mut line = Vec::new();

    loop {
        let oversized = match read_bounded_line(&mut input, &mut line, MAX_INPUT)
            .context("could not read request from stdin")?
        {
            Some(value) => value,
            None => break,
        };
        if oversized {
            coverage_hit(44);
            serde_json::to_writer(
                &mut output,
                &json!({ "error": "request exceeds size limit" }),
            )
            .context("could not write size-limit response")?;
            output
                .write_all(b"\n")
                .context("could not terminate response line")?;
            output.flush().context("could not flush response")?;
            continue;
        }
        if line.is_empty() {
            coverage_hit(45);
            continue;
        }

        let result = process_line(&line);

        match result {
            Ok(response) => {
                serde_json::to_writer(&mut output, &response)
                    .context("could not write response")?;
            }
            Err(error) => {
                serde_json::to_writer(&mut output, &json!({ "error": format!("{error:#}") }))
                    .context("could not write error response")?;
            }
        }
        output
            .write_all(b"\n")
            .context("could not terminate response line")?;
        output.flush().context("could not flush response")?;
    }
    Ok(())
}
#[cfg(feature = "coverage-guided")]
fn run_coverage_one_shot() -> Result<()> {
    use std::io::Cursor;

    let input = io::stdin();
    let mut reader = Cursor::new({
        let mut bytes = Vec::new();
        input.lock().read_to_end(&mut bytes)?;
        bytes
    });
    let mut line = Vec::new();
    let oversized = read_bounded_line(&mut reader, &mut line, MAX_INPUT)?;
    let result: Result<Response> = match oversized {
        None => {
            coverage_hit(40);
            bail!("empty fuzz input")
        }
        Some(true) => {
            coverage_hit(44);
            bail!("request exceeds size limit")
        }
        Some(false) if line.is_empty() => {
            coverage_hit(45);
            bail!("empty request line")
        }
        Some(false) => process_line(&line),
    };
    let response_value = match result {
        Ok(response) => serde_json::to_value(response)?,
        Err(error) => json!({ "error": format!("{error:#}") }),
    };
    let output = json!({ "response": response_value, "coverage": coverage_features() });
    serde_json::to_writer(io::stdout().lock(), &output)?;
    println!();
    Ok(())
}

fn main() {
    #[cfg(feature = "coverage-guided")]
    if std::env::args().nth(1).as_deref() == Some("--coverage-one-shot") {
        if let Err(error) = run_coverage_one_shot() {
            let _ = serde_json::to_writer(
                io::stdout().lock(),
                &json!({ "fatal": format!("{error:#}"), "coverage": coverage_features() }),
            );
            println!();
            std::process::exit(1);
        }
        return;
    }

    if let Err(error) = run() {
        let payload = json!({ "error": format!("{error:#}") });
        let _ = serde_json::to_writer(io::stdout().lock(), &payload);
        println!();
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn bounded_line_reader_caps_and_resynchronizes() {
        use std::io::Cursor;

        let input = b"ok\r\n12345678901234567890\nend\n";
        let mut reader = Cursor::new(input);
        let mut line = Vec::new();

        assert_eq!(
            super::read_bounded_line(&mut reader, &mut line, 4).expect("read first"),
            Some(false)
        );
        assert_eq!(line, b"ok");

        assert_eq!(
            super::read_bounded_line(&mut reader, &mut line, 4).expect("read oversized"),
            Some(true)
        );
        assert!(line.len() <= 6);

        assert_eq!(
            super::read_bounded_line(&mut reader, &mut line, 4).expect("read after oversized"),
            Some(false)
        );
        assert_eq!(line, b"end");
        assert_eq!(
            super::read_bounded_line(&mut reader, &mut line, 4).expect("eof"),
            None
        );
    }

    #[test]
    fn initialize_emits_reference_profile_state() {
        let state = spqr::initial_state(spqr::Params {
            direction: spqr::Direction::A2B,
            version: spqr::Version::V1,
            min_version: spqr::Version::V1,
            auth_key: &[0x42; 32],
            chain_params: spqr::ChainParams::default(),
        })
        .expect("initialize");
        assert!(!state.is_empty());
        let version = spqr::current_version(&state).expect("version");
        assert!(matches!(
            version,
            spqr::CurrentVersion::StillNegotiating {
                version: spqr::Version::V1,
                ..
            }
        ));
    }

    #[test]
    fn two_reference_endpoints_exchange_authenticated_messages() {
        let secret = [0x5Au8; 32];
        let mut alice = spqr::initial_state(spqr::Params {
            direction: spqr::Direction::A2B,
            version: spqr::Version::V1,
            min_version: spqr::Version::V1,
            auth_key: &secret,
            chain_params: spqr::ChainParams::default(),
        })
        .expect("alice init");
        let mut bob = spqr::initial_state(spqr::Params {
            direction: spqr::Direction::B2A,
            version: spqr::Version::V1,
            min_version: spqr::Version::V1,
            auth_key: &secret,
            chain_params: spqr::ChainParams::default(),
        })
        .expect("bob init");

        let mut rng = rand::rng();
        let sent = spqr::send(&alice, &mut rng).expect("alice send");
        let received = spqr::recv(&bob, &sent.msg).expect("bob receive");
        assert_eq!(sent.key, received.key, "first message keys must match");
        alice = sent.state;
        bob = received.state;

        let response = spqr::send(&bob, &mut rng).expect("bob send");
        let accepted = spqr::recv(&alice, &response.msg).expect("alice receive");
        assert_eq!(response.key, accepted.key, "reply message keys must match");
        alice = accepted.state;
        bob = response.state;

        let next = spqr::send(&alice, &mut rng).expect("alice next send");
        let next_accepted = spqr::recv(&bob, &next.msg).expect("bob next receive");
        assert_eq!(next.key, next_accepted.key, "next message keys must match");
    }

    #[test]
    fn malformed_reference_message_is_rejected() {
        // An empty V0 state is a valid disabled-SPQR state in the upstream API.
        assert!(spqr::recv(&Vec::new(), &Vec::new()).is_ok());

        let state = spqr::initial_state(spqr::Params {
            direction: spqr::Direction::B2A,
            version: spqr::Version::V1,
            min_version: spqr::Version::V1,
            auth_key: &[0x33; 32],
            chain_params: spqr::ChainParams::default(),
        })
        .expect("init");

        // Keep the V1 prefix, then provide a truncated protobuf varint.
        let malformed = vec![1, 0xFF];
        assert!(spqr::recv(&state, &malformed).is_err());
    }
}
