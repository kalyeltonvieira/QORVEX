from pathlib import Path
p = Path(r"D:\QORVEX\native\signal-spqr-reference\src\main.rs")
s = p.read_text(encoding="utf-8-sig")
start = s.index("fn run() -> Result<()> {")
end = s.index("\nfn main() {", start)
replacement = r"""fn run() -> Result<()> {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let mut line = Vec::new();

    loop {
        line.clear();
        let bytes_read = input
            .read_until(b'\n', &mut line)
            .context("could not read request from stdin")?;
        if bytes_read == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            continue;
        }

        let result = (|| -> Result<Response> {
            ensure!(line.len() <= MAX_INPUT, "request exceeds size limit");
            let request: Request =
                serde_json::from_slice(&line).context("request is not valid JSON")?;
            process(request)
        })();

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
        output.write_all(b"\n").context("could not terminate response line")?;
        output.flush().context("could not flush response")?;
    }
    Ok(())
}
"""
p.write_text(s[:start] + replacement + s[end:], encoding="utf-8")
print("Rust line reader repaired")
