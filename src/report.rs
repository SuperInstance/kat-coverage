//! Rendering of `kat-coverage-report/v1` (canonical JSON) and the human text
//! report. Both are deterministic byte-for-byte; tests freeze the JSON for
//! the real golden-digests manifest.

use crate::audit::{AuditReport, Fill, REPORT_SCHEMA};
use crate::json::Json;

pub fn render_json(r: &AuditReport) -> Json {
    let dims: Vec<Json> = r.dimensions.iter().map(dim_json).collect();
    let summary = Json::Obj(vec![
        ("dimensions".into(), Json::Int(r.dimensions.len() as i64)),
        ("blind_interior".into(), Json::Int(r.blind_interior as i64)),
        ("blind_edge".into(), Json::Int(r.blind_edge as i64)),
        ("blind_advisory".into(), Json::Int(r.blind_advisory as i64)),
        ("blind_total".into(), Json::Int(r.blind_total() as i64)),
        ("score_bps".into(), Json::Int(r.score_bps as i64)),
        ("verdict".into(), Json::Str(r.verdict.to_string())),
    ]);
    Json::Obj(vec![
        ("schema".into(), Json::Str(REPORT_SCHEMA.to_string())),
        ("generator".into(), Json::Str(format!("kat-coverage {}", crate::VERSION))),
        ("suite_id".into(), Json::Str(r.suite_id.clone())),
        ("case_count".into(), Json::Int(r.case_count as i64)),
        ("dimensions".into(), Json::Arr(dims)),
        ("summary".into(), summary),
    ])
}

fn dim_json(d: &crate::audit::DimReport) -> Json {
    let classes: Vec<Json> = d.classes.iter().map(class_json).collect();
    let mut o = vec![
        ("id".into(), Json::Str(d.id.clone())),
        (
            "param".into(),
            match &d.param {
                Some(p) => Json::Str(p.clone()),
                None => Json::Null,
            },
        ),
        ("kind".into(), Json::Str(d.kind.to_string())),
        (
            "modulus".into(),
            match d.modulus {
                Some(k) => Json::Int(k as i64),
                None => Json::Null,
            },
        ),
        ("total_classes".into(), Json::Int(d.total as i64)),
        ("covered_classes".into(), Json::Int(d.covered as i64)),
        ("blind_classes".into(), Json::Int(d.blind as i64)),
        ("score_bps".into(), Json::Int(d.score_bps as i64)),
        (
            "max_severity".into(),
            match d.max_severity {
                Some(sv) => Json::Str(sv.label().to_string()),
                None => Json::Null,
            },
        ),
        ("truncated_classes".into(), Json::Int(d.truncated as i64)),
    ];
    if let Some(n) = &d.note {
        o.push(("note".into(), Json::Str(n.clone())));
    }
    o.push(("classes".into(), Json::Arr(classes)));
    Json::Obj(o)
}

fn class_json(c: &crate::audit::ClassReport) -> Json {
    let mut o = vec![
        ("label".into(), Json::Str(c.label.clone())),
        ("covered".into(), Json::Bool(c.covered)),
        ("case_count".into(), Json::Int(c.count as i64)),
        ("severity".into(), Json::Str(c.severity.label().to_string())),
        ("witness".into(), Json::Str(c.witness.clone())),
    ];
    match &c.fill {
        Some(Fill::Param { param, value, seed }) => {
            let mut f = vec![
                ("kind".into(), Json::Str("param".into())),
                ("param".into(), Json::Str(param.clone())),
                ("value".into(), value.to_json()),
                ("seed".into(), Json::Int(*seed)),
            ];
            f.push((
                "note".into(),
                Json::Str("add a case setting this param; seed is a deterministic derived suggestion".into()),
            ));
            o.push(("fill".into(), Json::Obj(f)));
        }
        Some(Fill::Pin { case_id, draws, seed }) => {
            o.push((
                "fill".into(),
                Json::Obj(vec![
                    ("kind".into(), Json::Str("pin".into())),
                    ("case_id".into(), Json::Str(case_id.clone())),
                    ("set_field".into(), Json::Str("rng_draws".into())),
                    ("value".into(), Json::Int(*draws as i64)),
                    ("seed".into(), Json::Int(*seed)),
                    (
                        "note".into(),
                        Json::Str("pin draws-consumed on this existing case (replace with the true count)".into()),
                    ),
                ]),
            ));
        }
        None => o.push(("fill".into(), Json::Null)),
    }
    Json::Obj(o)
}

pub fn render_json_string(r: &AuditReport) -> String {
    render_json(r).pretty()
}

pub fn render_text(r: &AuditReport) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "kat-coverage {} — shape-class audit of suite '{}' ({} cases)\n",
        crate::VERSION,
        r.suite_id,
        r.case_count
    ));
    s.push_str("note: this audits the SUITE's shape coverage, not any implementation\n\n");
    for d in &r.dimensions {
        s.push_str(&format!(
            "DIM {:<24} kind={:<15} classes={:<4} covered={:<4} blind={:<4} score={:>5}bps{}\n",
            d.id,
            d.kind,
            d.total,
            d.covered,
            d.blind,
            d.score_bps,
            match d.max_severity {
                Some(sv) => format!(" max-severity={}", sv.label()),
                None => String::new(),
            }
        ));
        if d.truncated > 0 {
            s.push_str(&format!("     ({} classes truncated from enumeration)\n", d.truncated));
        }
        if let Some(n) = &d.note {
            s.push_str(&format!("     note: {}\n", n));
        }
        for c in d.classes.iter().filter(|c| !c.covered) {
            let fill = match &c.fill {
                Some(Fill::Param { param, value, seed }) => {
                    format!("  fill: {}={} seed={}", param, value.label(), seed)
                }
                Some(Fill::Pin { case_id, draws, seed }) => {
                    format!("  fill: pin {}.rng_draws={} seed={}", case_id, draws, seed)
                }
                None => String::new(),
            };
            s.push_str(&format!("  BLIND [{}] {}{}\n", c.severity.label(), c.witness, fill));
        }
    }
    s.push_str(&format!(
        "\nRESULT schema={} suite={} cases={} dims={} blind_interior={} blind_edge={} blind_advisory={} score={}bps verdict={}\n",
        REPORT_SCHEMA,
        r.suite_id,
        r.case_count,
        r.dimensions.len(),
        r.blind_interior,
        r.blind_edge,
        r.blind_advisory,
        r.score_bps,
        r.verdict
    ));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::audit;
    use crate::manifest::Manifest;

    const FIX: &str = r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"t","params":{"n":{"kind":"integer","bounds":[1,2]}},"cases":[{"case_id":"a","params":{"n":1},"rng_draws":1},{"case_id":"b","params":{"n":2},"rng_draws":1}]}"#;

    #[test]
    fn json_reparses_and_is_stable() {
        let m = Manifest::parse(FIX).unwrap();
        let r = audit(&m);
        let text = render_json_string(&r);
        let j = Json::parse(&text).unwrap();
        assert_eq!(j.pretty(), text);
        assert_eq!(j.get("schema").unwrap().as_str().unwrap(), REPORT_SCHEMA);
    }

    #[test]
    fn text_has_grep_friendly_result_line() {
        let m = Manifest::parse(FIX).unwrap();
        let r = audit(&m);
        let t = render_text(&r);
        assert!(t.contains("RESULT schema=kat-coverage-report/v1"));
        assert!(t.contains("verdict=COVERED"));
    }

    #[test]
    fn blind_class_renders_witness_and_fill() {
        let m = Manifest::parse(
            r#"{"schema":"kat-manifest/v1","moduli":[4],"suite_id":"w","params":{"n":{"kind":"integer","role":"index"}},"cases":[{"case_id":"a","params":{"n":4},"rng_draws":1}]}"#,
        )
        .unwrap();
        let r = audit(&m);
        let t = render_text(&r);
        assert!(t.contains("BLIND [interior] n ≡ 1 (mod 4): 0/1 cases  fill: n=1 seed="), "{}", t);
    }
}
