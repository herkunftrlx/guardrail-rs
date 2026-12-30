use crate::http::{Upstream, parse_upstream};
use crate::proxy::Mode;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Scan {
        input: InputSource,
        threshold: u8,
    },
    Redact {
        input: InputSource,
    },
    Proxy {
        listen: String,
        upstream: Upstream,
        mode: Mode,
        threshold: u8,
        redact_response: bool,
    },
    Bench,
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputSource {
    Stdin,
    File(String),
}

pub fn usage_text() -> &'static str {
    "Usage:
  guardrail-rs scan [FILE|-] [--threshold 60]
  guardrail-rs redact [FILE|-]
  guardrail-rs proxy --listen 127.0.0.1:8787 --upstream http://127.0.0.1:1234 [--mode warn|block] [--threshold 60] [--no-redact-response]
  guardrail-rs bench
  guardrail-rs help"
}

fn parse_threshold(raw: &str) -> Result<u8, String> {
    let val = raw
        .parse::<u8>()
        .map_err(|_| format!("invalid threshold '{raw}' (expected 0..=100)"))?;
    if val > 100 {
        return Err(format!("threshold {val} out of range (expected 0..=100)"));
    }
    Ok(val)
}

fn next_value<I: Iterator<Item = String>>(iter: &mut I, flag: &str) -> Result<String, String> {
    iter.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Command, String> {
    let mut iter = args.into_iter();
    let _bin = iter.next();

    let Some(sub) = iter.next() else {
        return Ok(Command::Help);
    };

    match sub.as_str() {
        "help" | "-h" | "--help" => Ok(Command::Help),
        "bench" => {
            if let Some(extra) = iter.next() {
                return Err(format!("unexpected argument '{extra}' for bench"));
            }
            Ok(Command::Bench)
        }
        "scan" => {
            let mut input = InputSource::Stdin;
            let mut saw_input = false;
            let mut threshold = 60u8;
            while let Some(arg) = iter.next() {
                if arg == "--threshold" {
                    threshold = parse_threshold(&next_value(&mut iter, "--threshold")?)?;
                } else if arg == "-" && !saw_input {
                    input = InputSource::Stdin;
                    saw_input = true;
                } else if !arg.starts_with('-') && !saw_input {
                    input = InputSource::File(arg);
                    saw_input = true;
                } else {
                    return Err(format!("unexpected argument '{arg}' for scan"));
                }
            }
            Ok(Command::Scan { input, threshold })
        }
        "redact" => {
            let mut input = InputSource::Stdin;
            let mut saw_input = false;
            for arg in iter {
                if arg == "-" && !saw_input {
                    input = InputSource::Stdin;
                    saw_input = true;
                } else if !arg.starts_with('-') && !saw_input {
                    input = InputSource::File(arg);
                    saw_input = true;
                } else {
                    return Err(format!("unexpected argument '{arg}' for redact"));
                }
            }
            Ok(Command::Redact { input })
        }
        "proxy" => {
            let mut listen: Option<String> = None;
            let mut upstream: Option<Upstream> = None;
            let mut mode = Mode::Warn;
            let mut threshold = 60u8;
            let mut redact_response = true;

            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "--listen" => {
                        listen = Some(next_value(&mut iter, "--listen")?);
                    }
                    "--upstream" => {
                        let raw = next_value(&mut iter, "--upstream")?;
                        upstream = Some(parse_upstream(&raw)?);
                    }
                    "--mode" => {
                        let raw = next_value(&mut iter, "--mode")?;
                        mode = match raw.as_str() {
                            "warn" => Mode::Warn,
                            "block" => Mode::Block,
                            other => {
                                return Err(format!(
                                    "invalid --mode '{other}' (expected warn or block)"
                                ));
                            }
                        };
                    }
                    "--threshold" => {
                        threshold = parse_threshold(&next_value(&mut iter, "--threshold")?)?;
                    }
                    "--no-redact-response" => {
                        redact_response = false;
                    }
                    other => {
                        return Err(format!("unknown argument '{other}' for proxy"));
                    }
                }
            }

            let listen =
                listen.ok_or_else(|| String::from("proxy requires --listen <ADDR:PORT>"))?;
            let upstream =
                upstream.ok_or_else(|| String::from("proxy requires --upstream <http://...>"))?;

            Ok(Command::Proxy {
                listen,
                upstream,
                mode,
                threshold,
                redact_response,
            })
        }
        other => Err(format!("unknown subcommand '{other}'\n\n{}", usage_text())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|i| i.to_string()).collect()
    }

    #[test]
    fn parses_scan_redact_bench_and_proxy() {
        assert_eq!(
            parse_args(s(&["guardrail-rs", "scan"])).unwrap(),
            Command::Scan {
                input: InputSource::Stdin,
                threshold: 60
            }
        );
        assert_eq!(
            parse_args(s(&["guardrail-rs", "scan", "prompt.txt"])).unwrap(),
            Command::Scan {
                input: InputSource::File(String::from("prompt.txt")),
                threshold: 60
            }
        );
        assert_eq!(
            parse_args(s(&["guardrail-rs", "redact", "-"])).unwrap(),
            Command::Redact {
                input: InputSource::Stdin
            }
        );
        assert_eq!(
            parse_args(s(&["guardrail-rs", "bench"])).unwrap(),
            Command::Bench
        );
        let cmd = parse_args(s(&[
            "guardrail-rs",
            "proxy",
            "--listen",
            "127.0.0.1:8787",
            "--upstream",
            "http://127.0.0.1:1234",
            "--mode",
            "block",
            "--threshold",
            "50",
        ]))
        .unwrap();
        match cmd {
            Command::Proxy {
                listen,
                upstream,
                mode,
                threshold,
                redact_response,
            } => {
                assert_eq!(listen, "127.0.0.1:8787");
                assert_eq!(upstream.port, 1234);
                assert_eq!(mode, Mode::Block);
                assert_eq!(threshold, 50);
                assert!(redact_response);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cmd_no_resp = parse_args(s(&[
            "guardrail-rs",
            "proxy",
            "--listen",
            "127.0.0.1:8787",
            "--upstream",
            "http://127.0.0.1:1234",
            "--no-redact-response",
        ]))
        .unwrap();
        match cmd_no_resp {
            Command::Proxy { redact_response, .. } => assert!(!redact_response),
            other => panic!("unexpected command: {other:?}"),
        }
    }
}
