//! KAT suite. The FIRST test is the crate's birth certificate: the REAL
//! spasim-gpu S1 golden-digests manifest (sha256 cba162f6…, pinned in the S4
//! arena policy) must audit to a byte-frozen report that NAMES the S4 blind
//! class `n ≡ 1 (mod 4): 0/10 cases` — the 4-alignment shape that let a
//! champion-class submission pass all ten goldens and die in fuzz.
//!
//! Expected values below are frozen from the 2026-12-31 build on Jetson Thor
//! (kat-coverage 0.1.0). Any byte drift in the report renderer fails here.

use kat_coverage::audit::{audit, Fill, Severity};
use kat_coverage::convert::golden_digests_text_to_manifest;
use kat_coverage::manifest::Manifest;
use kat_coverage::report::{render_json_string, render_text};
use kat_coverage::sha256::sha256_hex;
use kat_coverage::suggest::fill_manifest;

const GOLDEN: &str = include_str!("fixtures/golden-digests.json");
const BIRTH: &str = include_str!("fixtures/birth-report.json");

#[test]
fn golden_fixture_digest_is_the_s4_pinned_goldens() {
    // The S1 fixture we audit is byte-identical to the arena's goldens
    // (S4-REPORT.md pins goldens hash cba162f6…).
    assert_eq!(
        sha256_hex(GOLDEN.as_bytes()),
        "cba162f605eab4b15b4dbd17a140489b0e48f3f131a1342ba8489408ac7dc47a"
    );
}

#[test]
fn birth_certificate_real_manifest_freezes_and_names_the_s4_class() {
    let m = golden_digests_text_to_manifest(GOLDEN).expect("convert");
    let r = audit(&m);
    // Byte-frozen report (schema kat-coverage-report/v1).
    assert_eq!(render_json_string(&r), BIRTH, "birth report drift");
    // The S4 killer, named verbatim.
    let t = render_text(&r);
    assert!(
        t.contains("BLIND [interior] n ≡ 1 (mod 4): 0/10 cases"),
        "{}",
        t
    );
    assert!(t.contains("BLIND [interior] n ≡ 3 (mod 4): 0/10 cases"));
    assert_eq!(r.verdict, "GAPS");
    assert!(r.strict_fail());
}

#[test]
fn birth_report_congruence_facts() {
    let m = golden_digests_text_to_manifest(GOLDEN).unwrap();
    let r = audit(&m);
    let dim = |id: &str| r.dimensions.iter().find(|d| d.id == id).cloned().expect(id);
    // Every golden n is %4==0 → mod2 blind {1}; mod4 blind {1,2,3}; mod8
    // covered {0,4}; mod16 covered {0,4}.
    let d2 = dim("n/cong-mod2");
    assert_eq!((d2.covered, d2.blind), (1, 1));
    let d4 = dim("n/cong-mod4");
    assert_eq!((d4.covered, d4.blind), (1, 3));
    let d8 = dim("n/cong-mod8");
    assert_eq!((d8.covered, d8.blind), (2, 6));
    let d16 = dim("n/cong-mod16");
    assert_eq!((d16.covered, d16.blind), (2, 14));
    // ticks goldens are all even; %4 in {0,2}.
    let td = dim("ticks/cong-mod4");
    assert_eq!((td.covered, td.blind), (2, 2));
    // universe counts cover residues 0 and 1 only.
    let ud = dim("u/cong-mod4");
    assert_eq!((ud.covered, ud.blind), (2, 2));
    // modes 0/1/2 all appear; batched both appear.
    assert_eq!(dim("mode/values").blind, 0);
    assert_eq!(dim("batched/values").blind, 0);
    // seed param is never shape-audited (congruence of seeds is noise).
    assert!(!r.dimensions.iter().any(|d| d.id.starts_with("seed/")));
}

#[test]
fn birth_report_rng_streams_all_unpinned() {
    // S2's 6N-draws hazard folded in: golden-digests declares no draws pins,
    // so every case is an advisory finding (advisory never flips verdict).
    let m = golden_digests_text_to_manifest(GOLDEN).unwrap();
    let r = audit(&m);
    assert_eq!(r.blind_advisory, 10);
    let d = r.dimensions.iter().find(|x| x.id == "suite/rng-pins").unwrap();
    assert!(d.classes.iter().all(|c| !c.covered));
    assert_eq!(d.classes[0].severity, Severity::Advisory);
    assert!(d.classes[0].witness.contains("no draws-consumed pin"));
}

#[test]
fn birth_report_magnitude_blinds_medium_large() {
    let m = golden_digests_text_to_manifest(GOLDEN).unwrap();
    let r = audit(&m);
    let d = r.dimensions.iter().find(|x| x.id == "n/magnitude").unwrap();
    // bounds [1,4096] → quartiles; goldens span tiny..small and touch large
    // (2048 lands in bucket 2); interior blinds exist.
    assert!(d.classes.iter().any(|c| c.label.contains("medium") && !c.covered));
    assert_eq!(d.kind, "magnitude");
    assert!(d.classes.iter().all(|c| c.severity == Severity::Interior));
}

#[test]
fn birth_report_edges_name_classic_small_edges() {
    let m = golden_digests_text_to_manifest(GOLDEN).unwrap();
    let r = audit(&m);
    let d = r.dimensions.iter().find(|x| x.id == "n/edges").unwrap();
    for e in [1i64, 2, 3] {
        let label = format!("n = {} (size edge)", e);
        let c = d.classes.iter().find(|x| x.label == label).unwrap();
        assert!(!c.covered, "edge {} must be blind", e);
        assert_eq!(c.severity, Severity::Edge);
    }
    // 2^6 and 2^9 are covered by goldens (64, 960? no: 960 isn't an edge; 64 and
    // 512/1024? 1024 is blind, 512 and 64/128/4/2048 covered).
    for cov in [4i64, 64, 128, 512, 2048] {
        let label = format!("n = {} (size edge)", cov);
        assert!(d.classes.iter().any(|x| x.label == label && x.covered), "{}", label);
    }
    for blu in [1024i64, 1025, 2047, 2049] {
        let label = format!("n = {} (size edge)", blu);
        assert!(d.classes.iter().any(|x| x.label == label && !x.covered), "{}", label);
    }
}

#[test]
fn birth_report_fills_are_deterministic_and_in_class() {
    let m = golden_digests_text_to_manifest(GOLDEN).unwrap();
    let r = audit(&m);
    let d = r.dimensions.iter().find(|x| x.id == "n/cong-mod4").unwrap();
    let blind: Vec<&_> = d.classes.iter().filter(|c| !c.covered).collect();
    assert_eq!(blind.len(), 3);
    for (i, c) in blind.iter().enumerate() {
        let f = c.fill.as_ref().expect("fill present");
        let Fill::Param { param, value, seed } = f else { panic!("param fill") };
        assert_eq!(param, "n");
        let v = value.as_int().unwrap();
        assert_eq!(v % 4, (i as i64) + 1, "{}", c.label);
        assert!(*seed > 0 && *seed < (1i64 << 62));
    }
    // Rerun → identical bytes (determinism of the whole pipeline).
    let r2 = audit(&m);
    assert_eq!(render_json_string(&r), render_json_string(&r2));
}

#[test]
fn fill_closure_real_manifest_reaches_zero_blind() {
    let m = golden_digests_text_to_manifest(GOLDEN).unwrap();
    let r = audit(&m);
    let ext = fill_manifest(&m, &r);
    let r2 = audit(&ext);
    assert_eq!(r2.blind_interior, 0);
    assert_eq!(r2.blind_edge, 0);
    assert_eq!(r2.blind_advisory, 0);
    assert_eq!(r2.verdict, "COVERED");
    assert_eq!(r2.score_bps, 10_000);
    assert!(!r2.strict_fail());
    // Extended manifest must round-trip through JSON bytes (serialize → parse).
    let text = ext.to_json().pretty();
    let m2 = Manifest::parse(&text).expect("extended manifest reparses");
    assert_eq!(audit(&m2).verdict, "COVERED");
}

// ---------- synthetic suites ----------

const FULL: &str = r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"synth/full","params":{"n":{"kind":"integer","bounds":[1,4]},"tag":{"kind":"string","role":"enum","domain":["a","b"]}},"cases":[{"case_id":"a","params":{"n":1,"tag":"a"},"rng_draws":1},{"case_id":"b","params":{"n":2,"tag":"a"},"rng_draws":2},{"case_id":"c","params":{"n":3,"tag":"b"},"rng_draws":3},{"case_id":"d","params":{"n":4,"tag":"b"},"rng_draws":4}]}"#;

#[test]
fn synthetic_full_covered_score_one_strict_passes() {
    let m = Manifest::parse(FULL).unwrap();
    let r = audit(&m);
    assert_eq!(r.verdict, "COVERED");
    assert_eq!(r.score_bps, 10_000); // score 1.0 in basis points
    assert!(!r.strict_fail());
    assert!(r.dimensions.iter().all(|d| d.score_bps == 10_000));
}

const ONE: &str = r#"{"schema":"kat-manifest/v1","suite_id":"synth/one","params":{"n":{"kind":"integer","bounds":[1,16]}},"cases":[{"case_id":"a","params":{"n":8}}]}"#;

#[test]
fn synthetic_single_case_max_blind() {
    let m = Manifest::parse(ONE).unwrap();
    let r = audit(&m);
    assert_eq!(r.verdict, "GAPS");
    let d = r.dimensions.iter().find(|x| x.id == "n/cong-mod16").unwrap();
    assert_eq!((d.covered, d.blind), (1, 15));
    // The single pinned nowhere: 1 advisory blind (unpinned).
    assert_eq!(r.blind_advisory, 1);
    // All fills in bounds and in their class.
    for dim in &r.dimensions {
        for c in &dim.classes {
            if let Some(Fill::Param { value, .. }) = &c.fill {
                let v = value.as_int().unwrap();
                assert!((1..=16).contains(&v), "{}", c.label);
            }
        }
    }
    let ext = fill_manifest(&m, &r);
    assert_eq!(audit(&ext).verdict, "COVERED");
}

const ENUM_UNUSED: &str = r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"synth/enum","params":{"op":{"kind":"string","role":"enum","domain":["add","sub","mul"]},"n":{"kind":"integer","bounds":[1,4]}},"cases":[{"case_id":"a","params":{"op":"add","n":1},"rng_draws":1},{"case_id":"b","params":{"op":"add","n":2},"rng_draws":1},{"case_id":"c","params":{"op":"add","n":3},"rng_draws":1},{"case_id":"d","params":{"op":"add","n":4},"rng_draws":1}]}"#;

#[test]
fn synthetic_enum_value_never_used_is_named() {
    let m = Manifest::parse(ENUM_UNUSED).unwrap();
    let r = audit(&m);
    let d = r.dimensions.iter().find(|x| x.id == "op/values").unwrap();
    assert_eq!((d.covered, d.blind), (1, 2));
    let t = render_text(&r);
    assert!(t.contains("op = mul: 0/4 cases"), "{}", t);
    assert!(t.contains("op = sub: 0/4 cases"), "{}", t);
    // Interior blindness flips strict.
    assert!(r.strict_fail());
    let ext = fill_manifest(&m, &r);
    let r2 = audit(&ext);
    assert_eq!(r2.blind_total(), 0);
    // Fill set: the extended suite must actually carry the values.
    let ops: Vec<String> = ext
        .cases
        .iter()
        .filter_map(|c| c.param("op").map(|v| v.label()))
        .collect();
    assert!(ops.contains(&"mul".to_string()) && ops.contains(&"sub".to_string()));
}

#[test]
fn synthetic_edge_only_suite_blinds_interior() {
    // Cases at edges 1 and 2 only: congruence mod2 covered both, but the
    // interior (magnitude buckets beyond) blinds → the interior-vs-edge
    // distinction the report must make.
    let src = r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"synth/edgeonly","params":{"n":{"kind":"integer","bounds":[1,8]}},"cases":[{"case_id":"a","params":{"n":1},"rng_draws":1},{"case_id":"b","params":{"n":2},"rng_draws":1}]}"#;
    let m = Manifest::parse(src).unwrap();
    let r = audit(&m);
    assert_eq!(r.verdict, "GAPS");
    let e = r.dimensions.iter().find(|x| x.id == "n/edges").unwrap();
    let mag = r.dimensions.iter().find(|x| x.id == "n/magnitude").unwrap();
    assert!(e.classes.iter().any(|c| !c.covered && c.severity == Severity::Edge));
    assert!(mag.classes.iter().any(|c| !c.covered && c.severity == Severity::Interior));
    assert!(r.blind_interior >= 1 && r.blind_edge >= 1);
}

#[test]
fn synthetic_zero_one_two_edge_coverage() {
    // Bounds [0,3], moduli [2]: one case at n=0 → only edge 0 covered;
    // then 0+1; then 0+1+2.
    let mk = |vals: &[i64]| {
        let ps: Vec<String> = vals
            .iter()
            .map(|v| format!(r#"{{"case_id":"c{v}","params":{{"n":{v}}},"rng_draws":1}}"#))
            .collect();
        format!(
            r#"{{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"synth/edges0","params":{{"n":{{"kind":"integer","bounds":[0,3]}}}},"cases":[{}]}}"#,
            ps.join(",")
        )
    };
    let r0 = audit(&Manifest::parse(&mk(&[3])).unwrap());
    let e0 = r0.dimensions.iter().find(|x| x.id == "n/edges").unwrap();
    assert_eq!(e0.covered, 1); // only 3 (and hi==3) covered
    let r1 = audit(&Manifest::parse(&mk(&[0])).unwrap());
    let e1 = r1.dimensions.iter().find(|x| x.id == "n/edges").unwrap();
    assert!(e1.classes.iter().any(|c| c.label == "n = 0 (size edge)" && c.covered));
    assert!(e1.classes.iter().any(|c| c.label == "n = 1 (size edge)" && !c.covered));
    let r2 = audit(&Manifest::parse(&mk(&[0, 1, 2])).unwrap());
    let e2 = r2.dimensions.iter().find(|x| x.id == "n/edges").unwrap();
    assert_eq!(e2.covered, 3); // 0,1,2 covered; 3 blind until filled
    // n=2 hits interior class 0 mod 2? classes: 0 and 1 both covered by {0,1};
    // magnitude w=(4)/4=1 buckets [0,0],[1,1],[2,2],[3,3] → 3 blind interior.
    assert_eq!(r2.blind_interior, 1);
    let ext = fill_manifest(&r2_suite(&mk(&[0, 1, 2])), &r2);
    assert_eq!(audit(&ext).blind_total(), 0);
}

fn r2_suite(src: &str) -> Manifest {
    Manifest::parse(src).unwrap()
}

#[test]
fn synthetic_alignment_declared_stride_blind() {
    // A stride param pinned to multiples of 16: every alignment class except
    // residue 0 blinds, and the dimension is reported as alignment, not
    // plain congruence (the S4 class, generalized to pointer alignment).
    let src = r#"{"schema":"kat-manifest/v1","suite_id":"synth/stride","params":{"s":{"kind":"integer","role":"stride","bounds":[16,48]}},"cases":[{"case_id":"a","params":{"s":16},"rng_draws":1},{"case_id":"b","params":{"s":32},"rng_draws":1},{"case_id":"c","params":{"s":48},"rng_draws":1}]}"#;
    let m = Manifest::parse(src).unwrap();
    let r = audit(&m);
    let al4 = r.dimensions.iter().find(|d| d.id == "s/align-mod4").unwrap();
    assert_eq!(al4.kind, "alignment");
    assert_eq!((al4.covered, al4.blind), (1, 3));
    let al16 = r.dimensions.iter().find(|d| d.id == "s/align-mod16").unwrap();
    assert_eq!((al16.covered, al16.blind), (1, 15));
    // Witness style mentions alignment.
    let c = al16.classes.iter().find(|c| !c.covered && c.label == "s ≡ 1 (mod 16, alignment)").unwrap();
    assert_eq!(c.witness, "s ≡ 1 (mod 16, alignment): 0/3 cases");
    let ext = fill_manifest(&m, &r);
    assert_eq!(audit(&ext).blind_total(), 0);
}

#[test]
fn converter_mapping_documented_fields() {
    // Documented mapping spot-checks: spec_version→suite_id, name→case_id,
    // final_digest→expected_digest, n bounds pinned to the spec.
    let m = golden_digests_text_to_manifest(GOLDEN).unwrap();
    assert_eq!(m.suite_id, "spasim-gpu-spec/v1");
    assert_eq!(m.cases.len(), 10);
    assert_eq!(m.cases[0].case_id, "kat01_smoke");
    assert_eq!(
        m.cases[0].expected_digest.as_deref(),
        Some("aa3291667b6d73702491284a5b16ab8707ca4761cb26667ca20224357ebeb530")
    );
    assert_eq!(m.cases[0].param("n").unwrap().as_int(), Some(64));
    let sp = m.spec("n").unwrap();
    assert_eq!(sp.bounds, Some((1, 4096)));
    assert!(m.cases.iter().all(|c| c.rng_draws.is_none()));
    // The converter's manifest round-trips through kat-manifest/v1 text.
    let text = m.to_json().pretty();
    let m2 = Manifest::parse(&text).unwrap();
    assert_eq!(audit(&m2).score_bps, audit(&m).score_bps);
    assert_eq!(render_json_string(&audit(&m2)), BIRTH);
}
