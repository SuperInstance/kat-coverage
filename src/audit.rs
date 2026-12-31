//! The shape-class audit engine — the deep module of the crate.
//!
//! For every declared dimension we enumerate the CLASSES (congruence
//! residues, size edges, magnitude buckets, enum values, stream pins) and
//! count how many cases land in each. A class with zero cases is BLIND. The
//! audit speaks only about the SUITE (which shape classes its goldens touch),
//! never about any implementation — see README "what this does not prove".
//!
//! All arithmetic is integer (basis-point scores), so report bytes are
//! canonical across platforms.

use crate::manifest::{Kind, Manifest, ParamSpec, ParamValue, Role};
use crate::sha256::derived_seed;

pub const REPORT_SCHEMA: &str = "kat-coverage-report/v1";

/// Cap on the enumerated edge set (keeps reports bounded for huge declared
/// ranges; truncation is reported in the dimension's `truncated_classes`).
pub const EDGE_CAP: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// A missing class off the declared edges — the fuzz-stage killer.
    Interior,
    /// A missing structural edge (0/1/2/3, 2^j±1, bounds endpoints).
    Edge,
    /// Reported for attention, never flips the verdict (unpinned RNG streams).
    Advisory,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Interior => "interior",
            Severity::Edge => "edge",
            Severity::Advisory => "advisory",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Fill {
    /// Add a case with `param = value` (and a derived `seed` suggestion).
    Param {
        param: String,
        value: ParamValue,
        seed: i64,
    },
    /// Pin an existing case's RNG stream: set `rng_draws` on case `case_id`.
    Pin {
        case_id: String,
        draws: u64,
        seed: i64,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub struct ClassReport {
    pub label: String,
    pub covered: bool,
    pub count: usize,
    pub witness: String,
    pub severity: Severity,
    pub fill: Option<Fill>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DimReport {
    pub id: String,
    pub param: Option<String>,
    pub kind: &'static str,
    pub modulus: Option<u32>,
    pub total: usize,
    pub covered: usize,
    pub blind: usize,
    pub score_bps: u32,
    pub max_severity: Option<Severity>,
    pub truncated: usize,
    pub note: Option<String>,
    pub classes: Vec<ClassReport>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AuditReport {
    pub suite_id: String,
    pub case_count: usize,
    pub dimensions: Vec<DimReport>,
    pub blind_interior: usize,
    pub blind_edge: usize,
    pub blind_advisory: usize,
    pub score_bps: u32,
    pub verdict: &'static str,
}

impl AuditReport {
    /// Blind classes that flip the verdict (interior + edge; advisory never).
    pub fn blind_total(&self) -> usize {
        self.blind_interior + self.blind_edge
    }

    pub fn strict_fail(&self) -> bool {
        self.blind_total() > 0
    }

    pub fn class_state(&self, dim_id: &str, label: &str) -> Option<bool> {
        self.dimensions
            .iter()
            .find(|d| d.id == dim_id)
            .and_then(|d| d.classes.iter().find(|c| c.label == label))
            .map(|c| c.covered)
    }
}

/// The size-edge set for a declared [lo, hi]: {0,1,2,3} ∪ {2^j−1, 2^j, 2^j+1}
/// ∪ {lo, hi}, clipped to bounds, deduped, ascending. Capped at EDGE_CAP;
/// the second tuple value is the truncated-class count.
pub fn size_edges(lo: i64, hi: i64) -> (Vec<i64>, usize) {
    let mut cand: Vec<i64> = vec![0, 1, 2, 3, lo, hi];
    let mut p: i64 = 1; // 2^j
    loop {
        cand.push(p - 1);
        cand.push(p);
        cand.push(p + 1);
        if p > hi / 2 || p > (i64::MAX >> 1) {
            break;
        }
        p *= 2;
    }
    cand.retain(|&v| v >= lo && v <= hi);
    cand.sort_unstable();
    cand.dedup();
    let total = cand.len();
    cand.truncate(EDGE_CAP);
    (cand, total.saturating_sub(EDGE_CAP))
}

/// Arithmetic quartiles of [lo, hi] as (name, bucket_lo, bucket_hi). Uses
/// i128 internally so full i64 ranges can't overflow.
pub fn magnitude_buckets(lo: i64, hi: i64) -> Vec<(&'static str, i64, i64)> {
    let names = ["tiny", "small", "medium", "large"];
    let span = (hi as i128) - (lo as i128) + 1;
    let mut w = (span / 4) as i64;
    if w < 1 {
        w = 1;
    }
    let mut out = Vec::with_capacity(4);
    for j in 0..4usize {
        let b_lo = (lo as i128 + w as i128 * j as i128) as i64;
        let b_hi = if j == 3 {
            hi
        } else {
            (lo as i128 + w as i128 * (j as i128 + 1) - 1) as i64
        };
        if b_lo <= hi && b_lo <= b_hi {
            out.push((names[j], b_lo, b_hi));
        }
    }
    out
}

/// Smallest value in [lo, hi] with v ≡ r (mod k), if one exists in range.
pub fn first_in_class(lo: i64, hi: i64, k: u32, r: u32) -> Option<i64> {
    let k = k as i128;
    let r = r as i128;
    let v = (lo as i128) + (r - lo as i128).rem_euclid(k);
    if v >= lo as i128 && v <= hi as i128 {
        Some(v as i64)
    } else {
        None
    }
}

fn int_values(m: &Manifest, param: &str) -> Vec<i64> {
    m.cases
        .iter()
        .filter_map(|c| c.param(param).and_then(|v| v.as_int()))
        .collect()
}

fn bind(suite_id: &str, dim_id: &str, class_label: &str) -> String {
    format!("kat-coverage/{}/{}#{}", suite_id, dim_id, class_label)
}

struct Builder {
    dims: Vec<DimReport>,
}

impl Builder {
    fn dim(
        &mut self,
        id: String,
        param: Option<String>,
        kind: &'static str,
        modulus: Option<u32>,
        mut classes: Vec<ClassReport>,
        note: Option<String>,
        truncated: usize,
    ) {
        classes.sort_by(|a, b| a.label.cmp(&b.label));
        let covered = classes.iter().filter(|c| c.covered).count();
        let total = classes.len();
        let blind = total - covered;
        let score_bps = if total == 0 {
            10_000
        } else {
            (covered as u64 * 10_000 / total as u64) as u32
        };
        let max_severity = classes.iter().filter(|c| !c.covered).map(|c| c.severity).max();
        self.dims.push(DimReport {
            id,
            param,
            kind,
            modulus,
            total,
            covered,
            blind,
            score_bps,
            max_severity,
            truncated,
            note,
            classes,
        });
    }
}

/// Congruence-family classes (congruence or alignment): residues 0..k-1.
fn cong_classes(
    suite_id: &str,
    param: &str,
    dim_id: &str,
    k: u32,
    vals: &[i64],
    case_count: usize,
    align: bool,
    bounds: Option<(i64, i64)>,
) -> Vec<ClassReport> {
    let mut out = Vec::with_capacity(k as usize);
    for r in 0..k {
        let count = vals.iter().filter(|v| v.rem_euclid(k as i64) == r as i64).count();
        let label = if align {
            format!("{} ≡ {} (mod {}, alignment)", param, r, k)
        } else {
            format!("{} ≡ {} (mod {})", param, r, k)
        };
        let witness = format!("{}: {}/{} cases", label, count, case_count);
        let (lo, hi) = bounds.unwrap_or((0, i64::MAX / 2));
        let fill = if count > 0 {
            None
        } else {
            first_in_class(lo, hi, k, r).map(|v| Fill::Param {
                param: param.to_string(),
                value: ParamValue::Int(v),
                seed: derived_seed(&bind(suite_id, dim_id, &label)),
            })
        };
        out.push(ClassReport {
            label,
            covered: count > 0,
            count,
            witness,
            severity: Severity::Interior,
            fill,
        });
    }
    out
}

/// Audit a manifest into a report. Deterministic: same bytes on any platform.
pub fn audit(m: &Manifest) -> AuditReport {
    let case_count = m.cases.len();
    let mut b = Builder { dims: Vec::new() };

    for (name, spec) in &m.params {
        match (spec.kind, spec.role) {
            (Kind::Integer, Role::Size) | (Kind::Integer, Role::Count) => {
                audit_integer(&mut b, m, name, spec, case_count, false);
            }
            (Kind::Integer, Role::Index) => audit_integer(&mut b, m, name, spec, case_count, true),
            (Kind::Integer, Role::Stride) => audit_integer(&mut b, m, name, spec, case_count, false),
            (Kind::Integer, Role::Enum) => audit_values(&mut b, m, name, spec, case_count),
            (Kind::Integer, Role::Seed) => {}
            (Kind::Str, _) | (Kind::Bool, _) => audit_values(&mut b, m, name, spec, case_count),
        }
    }

    // RNG stream pins: every case should pin draws-consumed (the S2 hazard).
    {
        let mut classes = Vec::with_capacity(case_count);
        for c in &m.cases {
            let covered = c.rng_draws.is_some();
            let witness = match c.rng_draws {
                Some(d) => format!("{}: pinned at {} draws consumed", c.case_id, d),
                None => format!("{}: no draws-consumed pin (unpinned stream)", c.case_id),
            };
            let fill = if covered {
                None
            } else {
                Some(Fill::Pin {
                    case_id: c.case_id.clone(),
                    draws: 1,
                    seed: derived_seed(&bind(&m.suite_id, "suite/rng-pins", &c.case_id)),
                })
            };
            classes.push(ClassReport {
                label: c.case_id.clone(),
                covered,
                count: if covered { 1 } else { 0 },
                witness,
                severity: Severity::Advisory,
                fill,
            });
        }
        b.dim(
            "suite/rng-pins".to_string(),
            None,
            "rng-pins",
            None,
            classes,
            Some(
                "unpinned streams are advisory (never flip the verdict); pin draws-consumed per case to close"
                    .to_string(),
            ),
            0,
        );
    }

    let blind_interior = dim_blinds(&b.dims, Severity::Interior);
    let blind_edge = dim_blinds(&b.dims, Severity::Edge);
    let blind_advisory = dim_blinds(&b.dims, Severity::Advisory);
    let score_bps = if b.dims.is_empty() {
        10_000
    } else {
        (b.dims.iter().map(|d| d.score_bps as u64).sum::<u64>() / b.dims.len() as u64) as u32
    };
    let verdict = if blind_interior + blind_edge == 0 {
        "COVERED"
    } else {
        "GAPS"
    };
    AuditReport {
        suite_id: m.suite_id.clone(),
        case_count,
        dimensions: b.dims,
        blind_interior,
        blind_edge,
        blind_advisory,
        score_bps,
        verdict,
    }
}

fn dim_blinds(dims: &[DimReport], sev: Severity) -> usize {
    dims.iter().flat_map(|d| d.classes.iter()).filter(|c| !c.covered && c.severity == sev).count()
}

fn audit_integer(b: &mut Builder, m: &Manifest, name: &str, spec: &ParamSpec, case_count: usize, index_only: bool) {
    let vals = int_values(m, name);
    let moduli = match &spec.moduli {
        Some(ms) if !ms.is_empty() => ms.clone(),
        _ => m.moduli.clone(),
    };
    let role_label = if spec.role == Role::Stride { "stride" } else { "sizey" };
    for k in &moduli {
        let dim_id = format!("{}/cong-mod{}", name, k);
        let classes = cong_classes(&m.suite_id, name, &dim_id, *k, &vals, case_count, false, spec.bounds);
        b.dim(dim_id, Some(name.to_string()), "congruence", Some(*k), classes, None, 0);
    }
    if spec.role == Role::Stride {
        for k in &moduli {
            let dim_id = format!("{}/align-mod{}", name, k);
            let classes = cong_classes(&m.suite_id, name, &dim_id, *k, &vals, case_count, true, spec.bounds);
            b.dim(dim_id, Some(name.to_string()), "alignment", Some(*k), classes, None, 0);
        }
    }
    if index_only {
        // Index role: congruence only, even with bounds declared.
        let _ = role_label;
        return;
    }
    if let Some((lo, hi)) = spec.bounds {
        let (edges, truncated) = size_edges(lo, hi);
        let dim_id = format!("{}/edges", name);
        let mut classes = Vec::with_capacity(edges.len());
        for e in edges {
            let count = vals.iter().filter(|v| **v == e).count();
            let label = format!("{} = {} (size edge)", name, e);
            let witness = format!("{}: {}/{} cases", label, count, case_count);
            let fill = if count > 0 {
                None
            } else {
                Some(Fill::Param {
                    param: name.to_string(),
                    value: ParamValue::Int(e),
                    seed: derived_seed(&bind(&m.suite_id, &dim_id, &label)),
                })
            };
            classes.push(ClassReport {
                label,
                covered: count > 0,
                count,
                witness,
                severity: Severity::Edge,
                fill,
            });
        }
        b.dim(dim_id, Some(name.to_string()), "edges", None, classes, None, truncated);

        let dim_id = format!("{}/magnitude", name);
        let mut classes = Vec::new();
        for (bname, blo, bhi) in magnitude_buckets(lo, hi) {
            let count = vals.iter().filter(|v| **v >= blo && **v <= bhi).count();
            let label = format!("{} ∈ [{}, {}] (magnitude {})", name, blo, bhi, bname);
            let witness = format!("{}: {}/{} cases", label, count, case_count);
            let mid = blo + (bhi - blo) / 2;
            let fill = if count > 0 {
                None
            } else {
                Some(Fill::Param {
                    param: name.to_string(),
                    value: ParamValue::Int(mid),
                    seed: derived_seed(&bind(&m.suite_id, &dim_id, &label)),
                })
            };
            classes.push(ClassReport {
                label,
                covered: count > 0,
                count,
                witness,
                severity: Severity::Interior,
                fill,
            });
        }
        b.dim(dim_id, Some(name.to_string()), "magnitude", None, classes, None, 0);
    }
}

fn audit_values(b: &mut Builder, m: &Manifest, name: &str, spec: &ParamSpec, case_count: usize) {
    let observed: Vec<ParamValue> = m.cases.iter().filter_map(|c| c.param(name)).cloned().collect();
    let dim_id = format!("{}/values", name);
    match &spec.domain {
        Some(domain) => {
            let mut dom = domain.clone();
            dom.sort_by(|a, c| a.label().cmp(&c.label()));
            dom.dedup();
            let mut classes = Vec::with_capacity(dom.len());
            for d in dom {
                let count = observed.iter().filter(|v| *v == &d).count();
                let label = format!("{} = {}", name, d.label());
                let witness = format!("{}: {}/{} cases", label, count, case_count);
                let fill = if count > 0 {
                    None
                } else {
                    Some(Fill::Param {
                        param: name.to_string(),
                        value: d.clone(),
                        seed: derived_seed(&bind(&m.suite_id, &dim_id, &label)),
                    })
                };
                classes.push(ClassReport {
                    label,
                    covered: count > 0,
                    count,
                    witness,
                    severity: Severity::Interior,
                    fill,
                });
            }
            b.dim(dim_id, Some(name.to_string()), "values", None, classes, None, 0);
        }
        None => {
            // Observed-only: strings without a declared domain can never be
            // shown blind (the auditor does not invent values it was not told).
            let mut uniq: Vec<ParamValue> = observed.clone();
            uniq.sort_by(|a, c| a.label().cmp(&c.label()));
            uniq.dedup();
            let classes: Vec<ClassReport> = uniq
                .into_iter()
                .map(|d| {
                    let count = observed.iter().filter(|v| *v == &d).count();
                    let label = format!("{} = {}", name, d.label());
                    let witness = format!("{}: {}/{} cases", label, count, case_count);
                    ClassReport {
                        covered: true,
                        count,
                        witness,
                        severity: Severity::Advisory,
                        fill: None,
                        label,
                    }
                })
                .collect();
            b.dim(
                dim_id,
                Some(name.to_string()),
                "values-observed",
                None,
                classes,
                Some("no declared domain: only observed values are listed; declare domain to audit misses".to_string()),
                0,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;

    fn m(text: &str) -> Manifest {
        Manifest::parse(text).unwrap_or_else(|e| panic!("{}", e))
    }

    #[test]
    fn size_edges_in_bounds_and_deduped() {
        let (e, t) = size_edges(1, 16);
        assert_eq!(t, 0);
        assert!(e.contains(&1) && e.contains(&2) && e.contains(&3));
        assert!(e.contains(&15) && e.contains(&16));
        assert!(!e.contains(&17));
        assert!(!e.contains(&0));
        let mut s = e.clone();
        s.sort();
        s.dedup();
        assert_eq!(s, e);
    }

    #[test]
    fn size_edges_zero_bound_includes_zero() {
        let (e, _) = size_edges(0, 8);
        assert!(e.contains(&0) && e.contains(&7) && e.contains(&8));
    }

    #[test]
    fn size_edges_capped() {
        let (e, t) = size_edges(1, i64::MAX / 4);
        assert_eq!(e.len(), EDGE_CAP);
        assert!(t > 0);
        // i64::MAX range enumerates more than the cap (3 per power of two).
        let (e2, t2) = size_edges(1, 1 << 30);
        assert_eq!(t2, 0, "u32-scale bounds must not truncate, got {}", t2);
        assert!(e2.len() < EDGE_CAP);
    }

    #[test]
    fn magnitude_quartiles_tile_the_range() {
        let bs = magnitude_buckets(1, 100);
        assert_eq!(bs.len(), 4);
        assert_eq!(bs[0].1, 1);
        assert_eq!(bs[3].2, 100);
        for w in bs.windows(2) {
            assert_eq!(w[0].2 + 1, w[1].1);
        }
    }

    #[test]
    fn magnitude_extreme_range_no_overflow() {
        let bs = magnitude_buckets(0, i64::MAX);
        assert_eq!(bs.len(), 4);
        assert_eq!(bs[0].1, 0);
        assert_eq!(bs[3].2, i64::MAX);
    }

    #[test]
    fn first_in_class_basic() {
        assert_eq!(first_in_class(1, 4096, 4, 1), Some(1));
        assert_eq!(first_in_class(1, 4096, 4, 0), Some(4));
        assert_eq!(first_in_class(2, 4, 8, 5), None);
        assert_eq!(first_in_class(0, 10, 2, 1), Some(1));
        assert_eq!(first_in_class(i64::MAX - 3, i64::MAX, 4, 0), Some(i64::MAX - 3));
    }

    #[test]
    fn single_case_suite_blinds_most_interiors() {
        let man = m(r#"{"schema":"kat-manifest/v1","suite_id":"one","params":{"n":{"kind":"integer","bounds":[1,4]}},"cases":[{"case_id":"a","params":{"n":4}}]}"#);
        let r = audit(&man);
        assert_eq!(r.verdict, "GAPS");
        let cong = r.dimensions.iter().find(|d| d.id == "n/cong-mod4").unwrap();
        assert_eq!(cong.blind, 3); // residues 1,2,3 blind
        assert!(cong.classes.iter().any(|c| !c.covered && c.label == "n ≡ 1 (mod 4)"));
    }

    #[test]
    fn fully_covered_small_space_scores_10000() {
        let man = m(r#"{"schema":"kat-manifest/v1","suite_id":"full","moduli":[2],"params":{"n":{"kind":"integer","bounds":[1,4]}},"cases":[{"case_id":"a","params":{"n":1},"rng_draws":1},{"case_id":"b","params":{"n":2},"rng_draws":2},{"case_id":"c","params":{"n":3},"rng_draws":3},{"case_id":"d","params":{"n":4},"rng_draws":4}]}"#);
        let r = audit(&man);
        assert_eq!(r.blind_total(), 0, "report: {}", crate::report::render_text(&r));
        assert_eq!(r.verdict, "COVERED");
    }

    #[test]
    fn negative_values_use_euclid_residue() {
        let man = m(r#"{"schema":"kat-manifest/v1","suite_id":"neg","moduli":[4],"params":{"v":{"kind":"integer","role":"index"}},"cases":[{"case_id":"a","params":{"v":-3}}]}"#);
        let r = audit(&man);
        let d = r.dimensions.iter().find(|x| x.id == "v/cong-mod4").unwrap();
        assert!(d.classes.iter().any(|c| c.label == "v ≡ 1 (mod 4)" && c.covered));
    }

    #[test]
    fn stride_gets_alignment_dims() {
        let man = m(r#"{"schema":"kat-manifest/v1","suite_id":"al","params":{"s":{"kind":"integer","role":"stride","bounds":[8,8]}},"cases":[{"case_id":"a","params":{"s":8}}]}"#);
        let r = audit(&man);
        let a4 = r.dimensions.iter().find(|d| d.id == "s/align-mod4").unwrap();
        assert_eq!(a4.blind, 3); // only residue 0 covered
        assert_eq!(a4.kind, "alignment");
    }

    #[test]
    fn enum_value_never_used_is_blind_interior() {
        let man = m(r#"{"schema":"kat-manifest/v1","suite_id":"en","params":{"mode":{"kind":"integer","role":"enum","domain":[0,1,2]},"x":{"kind":"integer","role":"index","moduli":[2]}},"cases":[{"case_id":"a","params":{"mode":0,"x":0},"rng_draws":1},{"case_id":"b","params":{"mode":1,"x":1},"rng_draws":1}]}"#);
        let r = audit(&man);
        let d = r.dimensions.iter().find(|x| x.id == "mode/values").unwrap();
        assert_eq!(d.blind, 1);
        let blind = d.classes.iter().find(|c| !c.covered).unwrap();
        assert_eq!(blind.witness, "mode = 2: 0/2 cases");
        assert_eq!(blind.severity, Severity::Interior);
    }

    #[test]
    fn string_domain_coverage() {
        let man = m(r#"{"schema":"kat-manifest/v1","suite_id":"st","params":{"tag":{"kind":"string","role":"enum","domain":["red","green","blue"]}},"cases":[{"case_id":"a","params":{"tag":"red"}}]}"#);
        let r = audit(&man);
        let d = r.dimensions.iter().find(|x| x.id == "tag/values").unwrap();
        assert_eq!(d.covered, 1);
        assert_eq!(d.blind, 2);
    }

    #[test]
    fn string_without_domain_never_blinds() {
        let man = m(r#"{"schema":"kat-manifest/v1","suite_id":"s2","moduli":[],"params":{"tag":{"kind":"string"}},"cases":[{"case_id":"a","params":{"tag":"x"},"rng_draws":1}]}"#);
        let r = audit(&man);
        let d = r.dimensions.iter().find(|x| x.id == "tag/values").unwrap();
        assert_eq!(d.kind, "values-observed");
        assert_eq!(d.blind, 0);
        assert_eq!(r.verdict, "COVERED");
    }

    #[test]
    fn rng_pins_dimension() {
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"rp","params":{"n":{"kind":"integer","bounds":[1,2]}},"cases":[{"case_id":"a","params":{"n":1},"rng_draws":6},{"case_id":"b","params":{"n":2}}]}"#);
        let r = audit(&man);
        let d = r.dimensions.iter().find(|x| x.id == "suite/rng-pins").unwrap();
        assert_eq!(d.total, 2);
        assert_eq!(d.blind, 1);
        assert_eq!(r.blind_advisory, 1);
        assert_eq!(r.blind_total(), 0);
        assert_eq!(r.verdict, "COVERED");
    }

    #[test]
    fn score_bps_mean_of_dims() {
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[4],"suite_id":"sc","params":{"n":{"kind":"integer","role":"index"}},"cases":[{"case_id":"a","params":{"n":0},"rng_draws":1}]}"#);
        let r = audit(&man);
        let cong = r.dimensions.iter().find(|d| d.id == "n/cong-mod4").unwrap();
        assert_eq!(cong.score_bps, 2500);
        let rng = r.dimensions.iter().find(|d| d.id == "suite/rng-pins").unwrap();
        assert_eq!(rng.score_bps, 10000);
        assert_eq!(r.score_bps, 6250);
    }

    #[test]
    fn empty_cases_suite_all_blind() {
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"e0","params":{"n":{"kind":"integer","role":"index"}},"cases":[]}"#);
        let r = audit(&man);
        assert_eq!(r.case_count, 0);
        let d = r.dimensions.iter().find(|x| x.id == "n/cong-mod2").unwrap();
        assert_eq!(d.blind, 2);
        assert_eq!(r.verdict, "GAPS");
    }

    #[test]
    fn edge_only_suite_blinds_interior() {
        // Cases at 1 and 2 only (edges, mod2 both classes): interior blind is
        // the magnitude buckets 3,4 (bounds [1,4], w=1): residues? moduli[2]:
        // 1 odd,2 even → cong covered; edges {1,2,3,4} → 3,4 blind (edge);
        // magnitude [1,1],[2,2],[3,3],[4,4] → buckets 3,4 blind interior.
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[2],"suite_id":"eo","params":{"n":{"kind":"integer","bounds":[1,4]}},"cases":[{"case_id":"a","params":{"n":1},"rng_draws":1},{"case_id":"b","params":{"n":2},"rng_draws":1}]}"#);
        let r = audit(&man);
        assert!(r.blind_interior >= 1, "interior blindness expected");
        assert!(r.blind_edge >= 1);
        assert_eq!(r.verdict, "GAPS");
    }

    #[test]
    fn blind_class_witness_exact_format() {
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[4],"suite_id":"w","params":{"n":{"kind":"integer","role":"index"}},"cases":[{"case_id":"a","params":{"n":4},"rng_draws":1}]}"#);
        let r = audit(&man);
        let d = r.dimensions.iter().find(|x| x.id == "n/cong-mod4").unwrap();
        let c = d.classes.iter().find(|c| !c.covered && c.label == "n ≡ 1 (mod 4)").unwrap();
        assert_eq!(c.witness, "n ≡ 1 (mod 4): 0/1 cases");
        assert_eq!(c.fill.as_ref().map(|f| matches!(f, Fill::Param { param, .. } if param == "n")), Some(true));
    }

    #[test]
    fn per_param_moduli_override() {
        let man = m(r#"{"schema":"kat-manifest/v1","suite_id":"pm","params":{"n":{"kind":"integer","role":"index","moduli":[3]}},"cases":[{"case_id":"a","params":{"n":0},"rng_draws":1}]}"#);
        let r = audit(&man);
        assert!(r.dimensions.iter().any(|d| d.id == "n/cong-mod3"));
        assert!(!r.dimensions.iter().any(|d| d.id == "n/cong-mod4"));
    }

    #[test]
    fn class_state_lookup() {
        let man = m(r#"{"schema":"kat-manifest/v1","moduli":[4],"suite_id":"cs","params":{"n":{"kind":"integer","role":"index"}},"cases":[{"case_id":"a","params":{"n":4},"rng_draws":1}]}"#);
        let r = audit(&man);
        assert_eq!(r.class_state("n/cong-mod4", "n ≡ 0 (mod 4)"), Some(true));
        assert_eq!(r.class_state("n/cong-mod4", "n ≡ 1 (mod 4)"), Some(false));
        assert_eq!(r.class_state("nope/x", "whatever"), None);
    }
}