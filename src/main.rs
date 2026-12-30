use std::fs;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::net::TcpListener;
use std::process;
use std::time::Instant;

use guardrail_rs::cli::{Command, InputSource, parse_args, usage_text};
use guardrail_rs::detect;
use guardrail_rs::inject::{self, Verdict};
use guardrail_rs::proxy::{ProxyConfig, serve};
use guardrail_rs::redact;

fn read_input(src: &InputSource) -> Result<String, String> {
    match src {
        InputSource::Stdin => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed to read stdin: {e}"))?;
            Ok(buf)
        }
        InputSource::File(path) => {
            fs::read_to_string(path).map_err(|e| format!("failed to read '{path}': {e}"))
        }
    }
}

fn run_bench() {
    const TARGET_BYTES: usize = 64 * 1024;
    const ITERS: usize = 1000;

    let sample_chunk = "User asked about weather in Istanbul and sent notes to team@example.com with ref AKIAIOSFODNN7EXAMPLE. ";
    let mut payload = String::with_capacity(TARGET_BYTES + sample_chunk.len());
    while payload.len() < TARGET_BYTES {
        payload.push_str(sample_chunk);
    }
    payload.truncate(TARGET_BYTES);

    // Warm up compiled matchers before timing.
    let _ = black_box(detect::scan(&payload));
    let _ = black_box(inject::score(&payload));

    let started = Instant::now();
    let mut checksum = 0usize;
    for _ in 0..ITERS {
        let findings = detect::scan(black_box(&payload));
        let report = inject::score(black_box(&payload));
        checksum = checksum.wrapping_add(findings.len() + usize::from(report.score));
    }
    let elapsed = started.elapsed();
    let total_mb = (payload.len() as f64 * ITERS as f64) / (1024.0 * 1024.0);
    let mb_per_sec = total_mb / elapsed.as_secs_f64().max(1e-9);

    println!(
        "bench: {} KiB x {ITERS} = {total_mb:.2} MiB in {:.3} s ({mb_per_sec:.2} MiB/s) [checksum={checksum}]",
        payload.len() / 1024,
        elapsed.as_secs_f64()
    );
}

fn main() {
    let cmd = match parse_args(std::env::args()) {
        Ok(cmd) => cmd,
        Err(err) => {
            eprintln!("error: {err}");
            process::exit(2);
        }
    };

    let code = match cmd {
        Command::Help => {
            println!("{}", usage_text());
            0
        }
        Command::Scan { input, threshold } => match read_input(&input) {
            Ok(text) => {
                let findings = detect::scan(&text);
                let report = inject::score(&text);
                let verdict = report.verdict(threshold);

                for f in &findings {
                    println!("finding: {} [{}..{}]", f.kind.as_str(), f.start, f.end);
                }
                if report.hits.is_empty() {
                    println!(
                        "findings={} score={} verdict={}",
                        findings.len(),
                        report.score,
                        verdict.as_str()
                    );
                } else {
                    println!(
                        "findings={} score={} verdict={} hits={}",
                        findings.len(),
                        report.score,
                        verdict.as_str(),
                        report.hits.join(",")
                    );
                }

                if verdict == Verdict::Block {
                    2
                } else if !findings.is_empty() || verdict == Verdict::Suspicious {
                    1
                } else {
                    0
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                2
            }
        },
        Command::Redact { input } => match read_input(&input) {
            Ok(text) => {
                let out = redact::redact(&text);
                if let Err(err) = io::stdout().write_all(out.text.as_bytes()) {
                    eprintln!("error: failed to write stdout: {err}");
                    2
                } else {
                    0
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                2
            }
        },
        Command::Proxy {
            listen,
            upstream,
            mode,
            threshold,
            redact_response,
        } => match TcpListener::bind(&listen) {
            Ok(listener) => {
                eprintln!(
                    "guardrail-rs proxy listening on http://{listen} -> http://{} (mode={mode:?}, threshold={threshold}, redact_response={redact_response})",
                    upstream.connect_addr()
                );
                if let Err(err) = serve(
                    listener,
                    ProxyConfig {
                        upstream,
                        mode,
                        threshold,
                        redact_response,
                    },
                ) {
                    eprintln!("error: {err}");
                    1
                } else {
                    0
                }
            }
            Err(err) => {
                eprintln!("error: failed to bind '{listen}': {err}");
                1
            }
        },
        Command::Bench => {
            run_bench();
            0
        }
    };

    if code != 0 {
        process::exit(code);
    }
}
