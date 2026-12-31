//! Gap-filling suggestion generator (`suggest --fill`).
//!
//! Greedy, deterministic closure: apply RNG pins to existing cases, then
//! walk dimensions in report order; for every still-blind interior/edge
//! class not ALREADY covered by a fill case added so far (checked by
//! re-auditing the working suite), emit one new case hitting that class.
//! Re-auditing the extended manifest yields `blind_total == 0` — KAT-enforced
//! (fill-closure) for synthetic suites and the real golden manifest.

use crate::audit::{audit, AuditReport, Fill, Severity};
use crate::json::Json;
use crate::manifest::{Case, Kind, Manifest, ParamValue, Role};

fn slug(label: &str) -> String {
    let mut s = String::with_capacity(label.len());
    for ch in label.chars() {
        match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' => s.push(ch.to_ascii_lowercase()),
            ' ' | '=' | '≡' | '(' | ')' | '[' | ']' | ',' => s.push('-'),
            _ => {}
        }
    }
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    s.trim_matches('-').to_string()
}

/// Fallback param base for a suite with zero cases: smallest bound value or
/// first declared domain value.
fn base_params(m: &Manifest) -> Vec<(String, ParamValue)> {
    if let Some(c) = m.cases.first() {
        return c.params.clone();
    }
    let mut out = Vec::new();
    for (name, spec) in &m.params {
        let v = match spec.kind {
            Kind::Integer => match (spec.bounds, &spec.domain) {
                (_, Some(d)) => d[0].clone(),
                (Some((lo, _)), None) => ParamValue::Int(lo),
                (None, None) => ParamValue::Int(0),
            },
            _ => match &spec.domain {
                Some(d) => d[0].clone(),
                None => continue,
            },
        };
        out.push((name.clone(), v));
    }
    out
}

/// Build the extended manifest: pins applied to existing cases + one fill
/// case per still-uncovered blind class.
pub fn fill_manifest(m: &Manifest, report: &AuditReport) -> Manifest {
    let mut out = m.clone();
    // 1. Pins mutate existing cases (advisory closure).
    for d in &report.dimensions {
        for c in &d.classes {
            if let Some(Fill::Pin { case_id, draws, .. }) = &c.fill {
                if let Some(case) = out.cases.iter_mut().find(|x| &x.case_id == case_id) {
                    case.rng_draws = Some(*draws);
                }
            }
        }
    }
    // 2. Greedy param fills against a live re-audit of the working suite.
    for d in &report.dimensions {
        for c in &d.classes {
            if c.covered || c.severity == Severity::Advisory {
                continue;
            }
            let fill = match &c.fill {
                Some(f) => f.clone(),
                None => continue,
            };
            let Fill::Param { param, value, seed } = fill else {
                continue;
            };
            // Already covered by a previously-added fill case? Ask the
            // working suite directly (cheap: tiny case sets).
            let working = audit(&out);
            if working.class_state(&d.id, &c.label) == Some(true) {
                continue;
            }
            let mut pv = base_params(&out);
            let mut hit = false;
            for (k, v) in pv.iter_mut() {
                if *k == param {
                    *v = value.clone();
                    hit = true;
                }
            }
            if !hit {
                pv.push((param.clone(), value.clone()));
            }
            // Own the seed param if the suite declares seeds; keep stream
            // pins consistent with the (now fully pinned) working suite.
            if out.params.iter().any(|(n, sp)| *n == param && sp.role == Role::Seed || n == "seed" && sp.role == Role::Seed) {
                pv.retain(|(k, _)| k != "seed");
                pv.push(("seed".to_string(), ParamValue::Int(seed)));
            }
            let mut id = format!("fill-{}", slug(&c.label));
            let mut n = 2;
            while out.cases.iter().any(|x| x.case_id == id) {
                id = format!("fill-{}-{}", slug(&c.label), n);
                n += 1;
            }
            out.cases.push(Case {
                case_id: id,
                params: pv,
                expected_digest: None,
                rng_draws: Some(1),
            });
        }
    }
    out
}

/// JSON view: {"schema": "kat-coverage-suggest/v1", add_cases, pins,
/// extended_manifest}.
pub fn render_suggest_json(m: &Manifest, report: &AuditReport) -> Json {
    let ext = fill_manifest(m, report);
    let add: Vec<Json> = ext.cases[m.cases.len()..]
        .iter()
        .map(|case| {
            let co: Vec<(String, Json)> =
                case.params.iter().map(|(k, v)| (k.clone(), v.to_json())).collect();
            Json::Obj(vec![
                ("case_id".into(), Json::Str(case.case_id.clone())),
                ("params".into(), Json::Obj(co)),
            ])
        })
        .collect();
    let pins: Vec<Json> = m
        .cases
        .iter()
        .zip(ext.cases.iter())
        .filter(|(orig, newc)| orig.rng_draws.is_none() && newc.rng_draws.is_some())
        .map(|(orig, newc)| {
            Json::Obj(vec![
                ("case_id".into(), Json::Str(orig.case_id.clone())),
                ("set_field".into(), Json::Str("rng_draws".into())),
                ("value".into(), Json::Int(newc.rng_draws.unwrap() as i64)),
            ])
        })
        .collect();
    Json::Obj(vec![
        ("schema".into(), Json::Str("kat-coverage-suggest/v1".into())),
        ("suite_id".into(), Json::Str(m.suite_id.clone())),
        ("add_cases".into(), Json::Arr(add)),
        ("pins".into(), Json::Arr(pins)),
        ("extended_manifest".into(), ext.to_json()),
    ])
}

/// The extended manifest (base + fills + pins applied) — pipeable to audit.
pub fn extended_manifest(m: &Manifest, report: &AuditReport) -> Manifest {
    fill_manifest(m, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(text: &str) -> Manifest {
        Manifest::parse(text).unwrap()
    }

    #[test]
    fn slug_shape() {
        assert_eq!(slug("n ≡ 1 (mod 4)"), "n-1-mod-4");
        assert_eq!(slug("n = 2 (size edge)"), "n-2-size-edge");
        assert_eq!(slug("mode = 2"), "mode-2");
    }

    #[test]
    fn fill_closes_blind_classes() {
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[4],"suite_id":"fc","params":{"n":{"kind":"integer","bounds":[1,8]},"tag":{"kind":"string","role":"enum","domain":["a","b"]}},"cases":[{"case_id":"c1","params":{"n":8,"tag":"a"}}]}"#);
        let rep = audit(&man);
        assert!(rep.blind_total() > 0);
        let ext = fill_manifest(&man, &rep);
        let rep2 = audit(&ext);
        assert_eq!(rep2.blind_interior, 0, "{}", crate::report::render_text(&rep2));
        assert_eq!(rep2.blind_edge, 0);
        assert_eq!(rep2.blind_advisory, 0);
        assert_eq!(rep2.verdict, "COVERED");
        assert_eq!(rep2.score_bps, 10_000);
    }

    #[test]
    fn fill_ids_unique_and_deterministic() {
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"fd","params":{"n":{"kind":"integer","role":"index"}},"cases":[{"case_id":"a","params":{"n":0},"rng_draws":1}]}"#);
        let rep = audit(&man);
        let e1 = fill_manifest(&man, &rep);
        let e2 = fill_manifest(&man, &rep);
        assert_eq!(e1.to_json().pretty(), e2.to_json().pretty());
        let mut ids: Vec<&str> = e1.cases.iter().map(|c| c.case_id.as_str()).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n);
    }

    #[test]
    fn fill_on_caseless_suite_still_valid() {
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"z","params":{"n":{"kind":"integer","bounds":[1,2]}},"cases":[]}"#);
        let rep = audit(&man);
        let ext = fill_manifest(&man, &rep);
        let rep2 = audit(&ext);
        assert_eq!(rep2.blind_total(), 0);
    }
}