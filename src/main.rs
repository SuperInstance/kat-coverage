//! kat-coverage CLI.
//!
//! Exit codes (fleet convention): 0 audited/ok — 1 gaps under --strict —
//! 2 usage or I/O.

use kat_coverage::audit::audit;
use kat_coverage::{convert, report, selfcheck, suggest};
use std::process::ExitCode;

fn usage() -> String {
    format!(
        "kat-coverage {} — golden-suite shape-class auditor\n\n\
USAGE\n  \
  kat-coverage audit --manifest M.json [--json] [--strict]\n  \
  kat-coverage audit --golden-digests G.json [--json] [--strict]\n  \
  kat-coverage convert --golden-digests G.json          # -> kat-manifest/v1 on stdout\n  \
  kat-coverage suggest --manifest M.json --fill         # extended manifest filling every blind class\n  \
  kat-coverage kat                                      # self-check against frozen fixtures\n\n\
FLAGS\n  \
  --json      emit kat-coverage-report/v1 JSON instead of the text report\n  \
  --strict    exit 1 when any interior/edge class is blind (CI gate)\n  \
  --fill      (suggest) emit the full extended manifest, pipeable to audit\n  \
  --out F     write output to file F instead of stdout\n\n\
EXIT  0 audited-ok / 1 gaps-under-strict / 2 usage-io\n",
        kat_coverage::VERSION
    )
}

struct Args {
    cmd: String,
    manifest: Option<String>,
    golden: Option<String>,
    json: bool,
    strict: bool,
    fill: bool,
    out: Option<String>,
}

fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut a = Args {
        cmd: String::new(),
        manifest: None,
        golden: None,
        json: false,
        strict: false,
        fill: false,
        out: None,
    };
    let mut it = argv.iter();
    let cmd = it.next().ok_or("missing subcommand")?;
    if cmd.starts_with('-') {
        return Err(format!("unknown flag before subcommand: {}", cmd));
    }
    a.cmd = cmd.clone();
    while let Some(f) = it.next() {
        match f.as_str() {
            "--manifest" => a.manifest = it.next().cloned().map(Some).unwrap_or(None),
            "--golden-digests" => a.golden = it.next().cloned().map(Some).unwrap_or(None),
            "--json" => a.json = true,
            "--strict" => a.strict = true,
            "--fill" => a.fill = true,
            "--out" => a.out = it.next().cloned().map(Some).unwrap_or(None),
            other => return Err(format!("unknown flag: {}", other)),
        }
    }
    // Distinguish "flag given with missing value" (None) from "flag absent".
    Ok(a)
}

fn load_manifest(a: &Args) -> Result<kat_coverage::manifest::Manifest, String> {
    let (path, golden) = match (&a.manifest, &a.golden) {
        (Some(p), None) => (p.clone(), false),
        (None, Some(p)) => (p.clone(), true),
        (Some(_), Some(_)) => return Err("use only one of --manifest / --golden-digests".to_string()),
        (None, None) => return Err("audit/suggest require --manifest M.json or --golden-digests G.json".to_string()),
    };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("read {}: {}", path, e))?;
    if golden {
        convert::golden_digests_text_to_manifest(&text)
    } else {
        kat_coverage::manifest::Manifest::parse(&text)
    }
}

fn write_out(a: &Args, text: &str) -> Result<(), String> {
    match &a.out {
        Some(p) => std::fs::write(p, text).map_err(|e| format!("write {}: {}", p, e)),
        None => {
            print!("{}", text);
            Ok(())
        }
    }
}

fn run(argv: &[String]) -> i32 {
    let a = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("usage error: {}", e);
            eprint!("{}", usage());
            return 2;
        }
    };
    match a.cmd.as_str() {
        "audit" => {
            let m = match load_manifest(&a) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return 2;
                }
            };
            let rep = audit(&m);
            let text = if a.json { report::render_json_string(&rep) } else { report::render_text(&rep) };
            if let Err(e) = write_out(&a, &text) {
                eprintln!("error: {}", e);
                return 2;
            }
            if a.strict && rep.strict_fail() {
                return 1;
            }
            0
        }
        "convert" => {
            let gg = match (&a.golden, &a.manifest) {
                (Some(p), None) | (None, Some(p)) => p.clone(),
                _ => {
                    eprintln!("error: convert requires --golden-digests G.json");
                    return 2;
                }
            };
            let text = match std::fs::read_to_string(&gg) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error: read {}: {}", gg, e);
                    return 2;
                }
            };
            let m = match convert::golden_digests_text_to_manifest(&text) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return 2;
                }
            };
            if let Err(e) = write_out(&a, &m.to_json().pretty()) {
                eprintln!("error: {}", e);
                return 2;
            }
            0
        }
        "suggest" => {
            let m = match load_manifest(&a) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return 2;
                }
            };
            let rep = audit(&m);
            let out = if a.fill {
                suggest::extended_manifest(&m, &rep).to_json().pretty()
            } else {
                suggest::render_suggest_json(&m, &rep).pretty()
            };
            if let Err(e) = write_out(&a, &out) {
                eprintln!("error: {}", e);
                return 2;
            }
            0
        }
        "kat" => selfcheck::run(),
        "help" | "--help" | "-h" => {
            print!("{}", usage());
            0
        }
        other => {
            eprintln!("unknown subcommand: {}", other);
            eprint!("{}", usage());
            2
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        0 => ExitCode::SUCCESS,
        1 => ExitCode::FAILURE,
        _ => ExitCode::from(2),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn usage_lists_three_subcommands() {
        let u = super::usage();
        assert!(u.contains("audit --manifest"));
        assert!(u.contains("suggest --manifest"));
        assert!(u.contains("kat "));
    }
}