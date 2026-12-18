from pathlib import Path

root = Path(r"D:\QORVEX")
main_path = root / "native" / "signal-spqr-reference" / "src" / "main.rs"
src = main_path.read_text(encoding="utf-8-sig")

def replace_once(old: str, new: str, label: str) -> None:
    global src
    if old not in src:
        raise RuntimeError(f"patch anchor not found: {label}")
    src = src.replace(old, new, 1)

replace_once(
    'const MAX_MESSAGE: usize = 2 * 1024 * 1024;\n',
    '''const MAX_MESSAGE: usize = 2 * 1024 * 1024;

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
    (0..64).filter(|id| bits & (1u64 << id) != 0).map(|id| id as u16).collect()
}
''',
    "coverage counters",
)

replace_once(
    '''    ensure!(!value.is_empty(), "{label} must not be empty");
    ensure!(
        value.len() <= max_len * 2,
        "{label} exceeds encoded size limit"
    );
    let decoded = URL_SAFE_NO_PAD
        .decode(value.as_bytes())
        .with_context(|| format!("{label} is not valid base64url"))?;
    ensure!(decoded.len() <= max_len, "{label} exceeds size limit");
    ensure!(
        encode(&decoded) == value,
        "{label} is not canonical base64url"
    );
''',
    '''    if value.is_empty() {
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
''',
    "decode branch probes",
)

replace_once(
    '        "initialize" => {\n',
    '        "initialize" => {\n            coverage_hit(10);\n',
    "initialize op",
)
replace_once(
    '        "send" => {\n',
    '        "send" => {\n            coverage_hit(11);\n',
    "send op",
)
replace_once(
    '        "receive" => {\n',
    '        "receive" => {\n            coverage_hit(12);\n',
    "receive op",
)
replace_once(
    '        other => bail!("unsupported operation: {other}"),\n',
    '        other => { coverage_hit(13); bail!("unsupported operation: {other}") },\n',
    "unknown op",
)
replace_once(
    '''            let direction = match role {
                "A2B" => spqr::Direction::A2B,
                "B2A" => spqr::Direction::B2A,
                _ => bail!("role must be A2B or B2A"),
            };
            let state = spqr::initial_state(spqr::Params {
''',
    '''            let direction = match role {
                "A2B" => { coverage_hit(14); spqr::Direction::A2B },
                "B2A" => { coverage_hit(15); spqr::Direction::B2A },
                _ => { coverage_hit(16); bail!("role must be A2B or B2A") },
            };
            let state = match spqr::initial_state(spqr::Params {
''',
    "role branches",
)
replace_once(
    '''                chain_params: spqr::ChainParams::default(),
            })
            .context("reference SPQR initialization failed")?;
''',
    '''                chain_params: spqr::ChainParams::default(),
            }) {
                Ok(state) => { coverage_hit(20); state },
                Err(error) => { coverage_hit(21); return Err(error).context("reference SPQR initialization failed"); }
            };
''',
    "initial state result",
)
replace_once(
    '''            let sent = spqr::send(&state, &mut rng).context("reference SPQR send failed")?;
''',
    '''            let sent = match spqr::send(&state, &mut rng) {
                Ok(sent) => { coverage_hit(22); sent },
                Err(error) => { coverage_hit(23); return Err(error).context("reference SPQR send failed"); }
            };
''',
    "send result",
)
replace_once(
    '''            let received = spqr::recv(&state, &message).context("reference SPQR receive failed")?;
''',
    '''            let received = match spqr::recv(&state, &message) {
                Ok(received) => { coverage_hit(24); received },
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
''',
    "receive result",
)

# Instrument line-reader branches without changing its bounded behavior.
replace_once(
    '''                if !received_any {
                    return Ok(None);
                }
''',
    '''                if !received_any {
                    coverage_hit(40);
                    return Ok(None);
                }
''',
    "reader eof",
)
replace_once(
    '''            (consumed, buffer[consumed - 1] == b'\\n')
''',
    '''            let found_newline = buffer[consumed - 1] == b'\\n';
            if found_newline { coverage_hit(41); } else { coverage_hit(42); }
            (consumed, found_newline)
''',
    "reader newline",
)
replace_once(
    '''    if line.len() > maximum {
        oversized = true;
    }
    Ok(Some(oversized))
''',
    '''    if line.len() > maximum {
        oversized = true;
    }
    if oversized { coverage_hit(43); }
    Ok(Some(oversized))
''',
    "reader oversized",
)

# Pull JSON parsing into a reusable function for normal and one-shot fuzz modes.
replace_once(
    '''fn run() -> Result<()> {
''',
    '''fn process_line(line: &[u8]) -> Result<Response> {
    let request: Request = match serde_json::from_slice(line) {
        Ok(request) => { coverage_hit(30); request },
        Err(error) => { coverage_hit(31); return Err(error).context("request is not valid JSON"); }
    };
    process(request)
}

fn run() -> Result<()> {
''',
    "process line function",
)
replace_once(
    '''        if oversized {
            serde_json::to_writer(
''',
    '''        if oversized {
            coverage_hit(44);
            serde_json::to_writer(
''',
    "input exceeds limit",
)
replace_once(
    '''        if line.is_empty() {
            continue;
        }

        let result = (|| -> Result<Response> {
            let request: Request =
                serde_json::from_slice(&line).context("request is not valid JSON")?;
            process(request)
        })();
''',
    '''        if line.is_empty() {
            coverage_hit(45);
            continue;
        }

        let result = process_line(&line);
''',
    "replace normal request processing",
)

replace_once(
    '''fn main() {
    if let Err(error) = run() {
''',
    '''#[cfg(feature = "coverage-guided")]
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
        None => { coverage_hit(40); bail!("empty fuzz input") },
        Some(true) => { coverage_hit(44); bail!("request exceeds size limit") },
        Some(false) if line.is_empty() => { coverage_hit(45); bail!("empty request line") },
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
''',
    "coverage one shot main",
)

main_path.write_text(src, encoding="utf-8")

cargo_path = root / "native" / "signal-spqr-reference" / "Cargo.toml"
cargo = cargo_path.read_text(encoding="utf-8-sig")
if "[features]" not in cargo:
    cargo = cargo.replace(
        "[dependencies]\n",
        "[features]\ncoverage-guided = []\n\n[dependencies]\n",
        1,
    )
cargo_path.write_text(cargo, encoding="utf-8")

print("Rust coverage-guided feature and branch probes patched.")
