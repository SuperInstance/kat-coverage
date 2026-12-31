//! The `kat` self-check: runs the embedded birth-certificate fixture through
//! the full pipeline and compares bytes against the frozen expected report.
//!
//! Exit codes: 0 all checks pass, 1 a check failed (a finding), 2 could not
//! even execute (should be unreachable — everything is embedded).

use crate::audit::audit;
use crate::convert::golden_digests_text_to_manifest;
use crate::json::Json;
use crate::manifest::Manifest;
use crate::report::{render_json_string, render_text};
use crate::sha256::sha256_hex;
use crate::suggest::fill_manifest;

pub const GOLDEN_DIGESTS: &str = include_str!("../tests/fixtures/golden-digests.json");
pub const BIRTH_REPORT: &str = include_str!("../tests/fixtures/birth-report.json");

pub struct CheckResult {
    pub passed: usize,
    pub failed: usize,
    pub lines: Vec<String>,
    pub birth_sha: String,
}

pub fn run_checks() -> CheckResult {
    let mut lines = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;
    let check = |name: &str, ok: bool, detail: Option<String>, lines: &mut Vec<String>, p: &mut usize, f: &mut usize| {
        if ok {
            *p += 1;
            lines.push(format!("KAT {} ok", name));
        } else {
            *f += 1;
            lines.push(format!("KAT {} FAIL{}", name, detail.map(|d| format!(" — {}", d)).unwrap_or_default()));
        }
    };

    // 1. The real golden-digests manifest converts, audits, and reproduces
    //    the frozen birth report byte-for-byte.
    let birth_sha = sha256_hex(BIRTH_REPORT.as_bytes());
    let golden_ok = !GOLDEN_DIGESTS.contains("error"); // sanity: fixture is data
    check("fixture-golden-present", golden_ok, None, &mut lines, &mut passed, &mut failed);
    let (report_text, rep_opt) = match golden_digests_text_to_manifest(GOLDEN_DIGESTS) {
        Ok(man) => {
            let r = audit(&man);
            (render_json_string(&r), Some(r))
        }
        Err(e) => {
            check("birth-convert", false, Some(e), &mut lines, &mut passed, &mut failed);
            (String::new(), None)
        }
    };
    if rep_opt.is_some() {
        check(
            "birth-report-bytes",
            report_text == BIRTH_REPORT,
            if report_text == BIRTH_REPORT {
                None
            } else {
                Some(format!(
                    "live sha {} vs frozen {}",
                    sha256_hex(report_text.as_bytes()),
                    &birth_sha[..16]
                ))
            },
            &mut lines,
            &mut passed,
            &mut failed,
        );
        // 2. The birth certificate must NAME the S4 class.
        let rep = rep_opt.unwrap();
        let names = render_text(&rep).contains("BLIND [interior] n ≡ 1 (mod 4): 0/10 cases");
        check("birth-names-n-mod4", names, None, &mut lines, &mut passed, &mut failed);
        let g4 = rep.dimensions.iter().find(|d| d.id == "n/cong-mod4");
        check(
            "birth-mod4-blind-3",
            g4.map(|d| d.blind == 3 && d.covered == 1).unwrap_or(false),
            None,
            &mut lines,
            &mut passed,
            &mut failed,
        );
        check(
            "birth-verdict-gaps",
            rep.verdict == "GAPS" && rep.strict_fail(),
            None,
            &mut lines,
            &mut passed,
            &mut failed,
        );
        // 3. Frozen report re-parses and is canonical.
        let j = Json::parse(BIRTH_REPORT).ok().map(|x| x.pretty() == BIRTH_REPORT);
        check("birth-canonical-json", j == Some(true), None, &mut lines, &mut passed, &mut failed);
    }

    // 4. Fill closure on the real manifest: extended suite audits COVERED.
    if let Ok(man) = golden_digests_text_to_manifest(GOLDEN_DIGESTS) {
        let rep = audit(&man);
        let ext = fill_manifest(&man, &rep);
        let rep2 = audit(&ext);
        check(
            "fill-closure-real",
            rep2.blind_interior == 0 && rep2.blind_edge == 0 && rep2.blind_advisory == 0,
            Some(format!("residual interior={} edge={}", rep2.blind_interior, rep2.blind_edge)),
            &mut lines,
            &mut passed,
            &mut failed,
        );
    }

    // 5. Fully-covered synthetic: score 1.0, strict passes (exit 0).
    let full = Manifest::parse(FULL_SUITE);
    if let Ok(man) = &full {
        let r = audit(man);
        check(
            "synthetic-full-covered",
            r.verdict == "COVERED" && r.score_bps == 10_000 && !r.strict_fail(),
            Some(render_text(&r)),
            &mut lines,
            &mut passed,
            &mut failed,
        );
    }

    // 6. SHA-256 known vector guards the receipt function.
    check(
        "sha-abc",
        sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        None,
        &mut lines,
        &mut passed,
        &mut failed,
    );

    CheckResult { passed, failed, lines, birth_sha }
}

const FULL_SUITE: &str = r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"self/full","params":{"n":{"kind":"integer","bounds":[1,4]}},"cases":[{"case_id":"a","params":{"n":1},"rng_draws":1},{"case_id":"b","params":{"n":2},"rng_draws":2},{"case_id":"c","params":{"n":3},"rng_draws":3},{"case_id":"d","params":{"n":4},"rng_draws":4}]}"#;

/// CLI entry for `kat`. Prints KAT lines + RESULT + receipt; returns exit code.
pub fn run() -> i32 {
    let res = run_checks();
    for l in &res.lines {
        println!("{}", l);
    }
    println!("KAT schema=kat-coverage-report/v1 birth_sha256={}", res.birth_sha);
    println!(
        "RESULT schema=kat-selfcheck/v1 passed={} failed={} verdict={}",
        res.passed,
        res.failed,
        if res.failed == 0 { "PASS" } else { "FAIL" }
    );
    if res.failed == 0 {
        0
    } else {
        1
    }
}
