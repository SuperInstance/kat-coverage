//! CLI contract tests: exit codes, flags, file I/O. House convention:
//! 0 audited-ok — 1 gaps under --strict — 2 usage/IO.

use std::path::PathBuf;
use std::process::Command;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_kat-coverage"))
}

fn golden() -> String {
    format!("{}", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/golden-digests.json"))
}

fn run(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin()).args(args).output().expect("spawn");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn audit_text_exits_zero_by_default_even_with_gaps() {
    let (code, stdout, _) = run(&["audit", "--golden-digests", &golden()]);
    assert_eq!(code, 0);
    assert!(stdout.contains("RESULT schema=kat-coverage-report/v1"));
    assert!(stdout.contains("verdict=GAPS"));
    assert!(stdout.contains("BLIND [interior] n ≡ 1 (mod 4): 0/10 cases"));
}

#[test]
fn audit_strict_exits_one_on_blind_classes() {
    let (code, _, _) = run(&["audit", "--golden-digests", &golden(), "--strict"]);
    assert_eq!(code, 1);
}

#[test]
fn audit_json_emits_schema_and_reparses_marker() {
    let (code, stdout, _) = run(&["audit", "--golden-digests", &golden(), "--json"]);
    assert_eq!(code, 0);
    assert!(stdout.starts_with("{\n"));
    assert!(stdout.contains("\"schema\": \"kat-coverage-report/v1\""));
    assert!(stdout.contains("\"suite_id\": \"spasim-gpu-spec/v1\""));
    assert!(stdout.ends_with("}\n"));
}

#[test]
fn convert_then_audit_manifest_matches_direct_audit() {
    let tmp = std::env::temp_dir().join(format!("katcov-conv-{}.json", std::process::id()));
    let (code, _, err) = run(&["convert", "--golden-digests", &golden(), "--out", tmp.to_str().unwrap()]);
    assert_eq!(code, 0, "{}", err);
    let mp = tmp.to_str().unwrap();
    let (c1, o1, _) = run(&["audit", "--manifest", mp, "--json"]);
    let (c2, o2, _) = run(&["audit", "--golden-digests", &golden(), "--json"]);
    assert_eq!((c1, c2), (0, 0));
    assert_eq!(o1, o2, "converted manifest must audit identically");
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn suggest_fill_output_reaudits_covered_strict() {
    let tmp = std::env::temp_dir().join(format!("katcov-fill-{}.json", std::process::id()));
    let (code, _, err) = run(&[
        "suggest",
        "--golden-digests",
        &golden(),
        "--fill",
        "--out",
        tmp.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{}", err);
    let mp = tmp.to_str().unwrap();
    let (c2, out2, err2) = run(&["audit", "--manifest", mp, "--strict"]);
    assert_eq!(c2, 0, "extended suite must pass strict: {} {}", out2, err2);
    assert!(out2.contains("verdict=COVERED"));
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn kat_selfcheck_exits_zero() {
    let (code, stdout, _) = run(&["kat"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("verdict=PASS"));
    assert!(stdout.contains("birth_sha256="));
}

#[test]
fn missing_file_is_exit_two() {
    let (code, _, err) = run(&["audit", "--manifest", "/nonexistent/nope.json"]);
    assert_eq!(code, 2);
    assert!(err.contains("read"), "{}", err);
}

#[test]
fn unknown_flag_and_subcommand_are_exit_two() {
    assert_eq!(run(&["audit", "--wat", "x"]).0, 2);
    assert_eq!(run(&["frobnicate"]).0, 2);
    assert_eq!(run(&["--flag-first"]).0, 2);
    assert_eq!(run(&["audit"]).0, 2); // no inputs
}

#[test]
fn both_input_flags_conflict_exit_two() {
    let (code, _, err) = run(&["audit", "--manifest", "a.json", "--golden-digests", "b.json"]);
    assert_eq!(code, 2);
    assert!(err.contains("only one"), "{}", err);
}

#[test]
fn malformed_manifest_exit_two_with_context() {
    let tmp = std::env::temp_dir().join(format!("katcov-bad-{}.json", std::process::id()));
    std::fs::write(&tmp, r#"{"schema":"kat-manifest/v0","suite_id":"x","cases":[]}"#).unwrap();
    let mp = tmp.to_str().unwrap();
    let (code, _, err) = run(&["audit", "--manifest", mp]);
    assert_eq!(code, 2);
    assert!(err.contains("kat-manifest/v1"), "{}", err);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn help_exits_zero() {
    let (code, stdout, _) = run(&["help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("EXIT  0 audited-ok / 1 gaps-under-strict / 2 usage-io"));
}
