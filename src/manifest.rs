//! `kat-manifest/v1` — schema, parsing, validation.
//!
//! A manifest declares a KAT suite: an id, per-parameter shape metadata, and
//! the cases (input params + optional expected digest + optional RNG-pin).
//! Everything the auditor can say is bounded by what is DECLARED here; see
//! README "what it does / does not prove".

use crate::json::Json;

pub const SCHEMA: &str = "kat-manifest/v1";

/// Default congruence/alignment moduli (S4's class was mod 4; 2/8/16 catch
/// the rest of the vectorization family).
pub const DEFAULT_MODULI: [u32; 4] = [2, 4, 8, 16];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamValue {
    Int(i64),
    Str(String),
    Bool(bool),
}

impl ParamValue {
    pub fn label(&self) -> String {
        match self {
            ParamValue::Int(v) => v.to_string(),
            ParamValue::Str(s) => s.clone(),
            ParamValue::Bool(b) => b.to_string(),
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            ParamValue::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn to_json(&self) -> Json {
        match self {
            ParamValue::Int(v) => Json::Int(*v),
            ParamValue::Str(s) => Json::Str(s.clone()),
            ParamValue::Bool(b) => Json::Bool(*b),
        }
    }

    fn from_json(v: &Json, at: &str) -> Result<ParamValue, String> {
        match v {
            Json::Int(i) => Ok(ParamValue::Int(*i)),
            Json::Str(s) => Ok(ParamValue::Str(s.clone())),
            Json::Bool(b) => Ok(ParamValue::Bool(*b)),
            other => Err(format!("{}: param values must be integer|string|bool, got {}", at, other.type_name())),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Integer,
    Str,
    Bool,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Integer => "integer",
            Kind::Str => "string",
            Kind::Bool => "bool",
        }
    }
}

/// What shape dimensions apply to a parameter. Only `Integer` carries
/// Size/Count/Index/Stride/Seed; `Enum` (int or string) and plain `Str`
/// carry value coverage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Length-like: congruence + edges + magnitude (edges/magnitude need bounds).
    Size,
    /// Count-like: same dimensions as Size.
    Count,
    /// Index-like: congruence only unless bounds declared.
    Index,
    /// Declared pointer/stride: alignment classes mod {2,4,8,16}.
    Stride,
    /// Finite value set (requires `domain`).
    Enum,
    /// RNG seed: no shape dimensions; contributes to stream-pin reporting.
    Seed,
}

impl Role {
    fn parse(s: &str, at: &str) -> Result<Role, String> {
        match s {
            "size" => Ok(Role::Size),
            "count" => Ok(Role::Count),
            "index" => Ok(Role::Index),
            "stride" | "pointer" => Ok(Role::Stride),
            "enum" => Ok(Role::Enum),
            "seed" => Ok(Role::Seed),
            other => Err(format!("{}: unknown role '{}'", at, other)),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Role::Size => "size",
            Role::Count => "count",
            Role::Index => "index",
            Role::Stride => "stride",
            Role::Enum => "enum",
            Role::Seed => "seed",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParamSpec {
    pub kind: Kind,
    pub role: Role,
    pub bounds: Option<(i64, i64)>,
    pub domain: Option<Vec<ParamValue>>,
    pub moduli: Option<Vec<u32>>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Case {
    pub case_id: String,
    pub params: Vec<(String, ParamValue)>,
    pub expected_digest: Option<String>,
    /// Draws consumed by this case's RNG stream (the S2 stream-position pin).
    pub rng_draws: Option<u64>,
}

impl Case {
    pub fn param(&self, name: &str) -> Option<&ParamValue> {
        self.params.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Manifest {
    pub suite_id: String,
    pub moduli: Vec<u32>,
    pub params: Vec<(String, ParamSpec)>,
    pub cases: Vec<Case>,
}

fn req<'a>(obj: &'a Json, key: &str, at: &str) -> Result<&'a Json, String> {
    obj.get(key)
        .ok_or_else(|| format!("{}: missing required field '{}'", at, key))
}

fn parse_moduli(v: &Json, at: &str) -> Result<Vec<u32>, String> {
    let arr = v
        .as_arr()
        .ok_or_else(|| format!("{}: must be an array of integers", at))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, m) in arr.iter().enumerate() {
        let mv = m
            .as_int()
            .ok_or_else(|| format!("{}[{}]: modulus must be an integer", at, i))?;
        if mv < 2 || mv > 1024 {
            return Err(format!("{}[{}]: modulus must be in 2..=1024", at, i));
        }
        out.push(mv as u32);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn parse_domain(v: &Json, at: &str) -> Result<Vec<ParamValue>, String> {
    let arr = v
        .as_arr()
        .ok_or_else(|| format!("{}: domain must be an array", at))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, d) in arr.iter().enumerate() {
        out.push(ParamValue::from_json(d, &format!("{}[{}]", at, i))?);
    }
    if out.is_empty() {
        return Err(format!("{}: domain must not be empty", at));
    }
    Ok(out)
}

fn parse_case_params(v: &Json, at: &str) -> Result<Vec<(String, ParamValue)>, String> {
    match v {
        Json::Obj(m) => {
            let mut out = Vec::with_capacity(m.len());
            for (k, val) in m {
                out.push((k.clone(), ParamValue::from_json(val, &format!("{}.{}", at, k))?));
            }
            Ok(out)
        }
        other => Err(format!("{}: params must be an object, got {}", at, other.type_name())),
    }
}

impl Manifest {
    /// Parse + validate `kat-manifest/v1`.
    pub fn from_json(root: &Json) -> Result<Manifest, String> {
        let obj = match root {
            Json::Obj(_) => root,
            other => return Err(format!("manifest root must be an object, got {}", other.type_name())),
        };
        let schema = req(obj, "schema", "manifest")?
            .as_str()
            .ok_or("manifest.schema must be a string")?;
        if schema != SCHEMA {
            return Err(format!("manifest.schema must be '{}', got '{}'", SCHEMA, schema));
        }
        let suite_id = req(obj, "suite_id", "manifest")?
            .as_str()
            .ok_or("manifest.suite_id must be a string")?
            .to_string();
        if suite_id.is_empty() {
            return Err("manifest.suite_id must not be empty".to_string());
        }
        let moduli = match obj.get("moduli") {
            Some(m) => parse_moduli(m, "manifest.moduli")?,
            None => DEFAULT_MODULI.to_vec(),
        };

        // Declared params.
        let mut params: Vec<(String, ParamSpec)> = Vec::new();
        if let Some(pd) = obj.get("params") {
            let pmap = match pd {
                Json::Obj(m) => m,
                other => return Err(format!("manifest.params must be an object, got {}", other.type_name())),
            };
            for (name, spec) in pmap {
                let at = format!("manifest.params.{}", name);
                let sobj = match spec {
                    Json::Obj(_) => spec,
                    other => return Err(format!("{}: must be an object, got {}", at, other.type_name())),
                };
                let kind = match sobj.get("kind") {
                    Some(k) => match k.as_str() {
                        Some("integer") => Kind::Integer,
                        Some("string") => Kind::Str,
                        Some("bool") => Kind::Bool,
                        _ => return Err(format!("{}.kind must be integer|string|bool", at)),
                    },
                    None => return Err(format!("{}: missing required field 'kind'", at)),
                };
                let role = match sobj.get("role") {
                    Some(r) => Role::parse(r.as_str().ok_or(format!("{}.role must be a string", at))?, &at)?,
                    None if kind != Kind::Integer => Role::Enum,
                    None => Role::Size,
                };
                if kind != Kind::Integer && !matches!(role, Role::Enum) {
                    return Err(format!("{}: non-integer params only support role 'enum'", at));
                }
                let bounds = match sobj.get("bounds") {
                    Some(b) => {
                        let arr = b
                            .as_arr()
                            .ok_or(format!("{}.bounds must be [lo, hi]", at))?
                            .to_vec();
                        if arr.len() != 2 {
                            return Err(format!("{}.bounds must have exactly 2 elements", at));
                        }
                        let lo = arr[0]
                            .as_int()
                            .ok_or(format!("{}.bounds[0] must be an integer", at))?;
                        let hi = arr[1]
                            .as_int()
                            .ok_or(format!("{}.bounds[1] must be an integer", at))?;
                        if lo > hi {
                            return Err(format!("{}.bounds: lo ({}) > hi ({})", at, lo, hi));
                        }
                        Some((lo, hi))
                    }
                    None => None,
                };
                let mut domain = match sobj.get("domain") {
                    Some(d) => Some(parse_domain(d, &format!("{}.domain", at))?),
                    None => None,
                };
                if kind == Kind::Integer && role == Role::Enum && domain.is_none() {
                    return Err(format!("{}: integer role 'enum' requires a non-empty domain", at));
                }
                if kind == Kind::Bool && domain.is_none() {
                    domain = Some(vec![ParamValue::Bool(false), ParamValue::Bool(true)]);
                }
                if role == Role::Stride && bounds.is_none() {
                    return Err(format!("{}: role 'stride' requires bounds", at));
                }
                let pmoduli = match sobj.get("moduli") {
                    Some(m) => Some(parse_moduli(m, &format!("{}.moduli", at))?),
                    None => None,
                };
                if role == Role::Seed && (bounds.is_some() || domain.is_some() || pmoduli.is_some()) {
                    return Err(format!("{}: role 'seed' takes no bounds/domain/moduli", at));
                }
                params.push((
                    name.clone(),
                    ParamSpec {
                        kind,
                        role,
                        bounds,
                        domain,
                        moduli: pmoduli,
                    },
                ));
            }
        }

        // Cases.
        let carr = req(obj, "cases", "manifest")?
            .as_arr()
            .ok_or("manifest.cases must be an array")?
            .to_vec();
        let mut cases: Vec<Case> = Vec::with_capacity(carr.len());
        for (ci, cj) in carr.iter().enumerate() {
            let at = format!("manifest.cases[{}]", ci);
            let cobj = match cj {
                Json::Obj(_) => cj,
                other => return Err(format!("{}: must be an object, got {}", at, other.type_name())),
            };
            let case_id = req(cobj, "case_id", &at)?
                .as_str()
                .ok_or(format!("{}.case_id must be a string", at))?
                .to_string();
            if case_id.is_empty() {
                return Err(format!("{}.case_id must not be empty", at));
            }
            if cases.iter().any(|c| c.case_id == case_id) {
                return Err(format!("{}.case_id '{}' duplicates an earlier case", at, case_id));
            }
            let pvals = parse_case_params(req(cobj, "params", &at)?, &format!("{}.params", at))?;
            let expected_digest = match cobj.get("expected_digest") {
                Some(e) => {
                    let s = e
                        .as_str()
                        .ok_or(format!("{}.expected_digest must be a string", at))?
                        .to_string();
                    if s.is_empty() {
                        return Err(format!("{}.expected_digest must not be empty", at));
                    }
                    Some(s)
                }
                None => None,
            };
            let rng_draws = match cobj.get("rng_draws") {
                Some(r) => {
                    let v = r
                        .as_int()
                        .ok_or(format!("{}.rng_draws must be an integer", at))?;
                    if v < 0 {
                        return Err(format!("{}.rng_draws must be >= 0", at));
                    }
                    Some(v as u64)
                }
                None => None,
            };
            // Validate + infer param declarations against case values.
            for (name, val) in &pvals {
                let at2 = format!("{}.params.{}", at, name);
                let k = match val {
                    ParamValue::Int(_) => Kind::Integer,
                    ParamValue::Str(_) => Kind::Str,
                    ParamValue::Bool(_) => Kind::Bool,
                };
                match params.iter().find(|(n, _)| n == name) {
                    Some((_, spec)) => {
                        if spec.kind != k {
                            return Err(format!(
                                "{}: declared kind '{}' but value is {}",
                                at2,
                                spec.kind.label(),
                                k.label()
                            ));
                        }
                        if let Some(dom) = &spec.domain {
                            if !dom.contains(val) {
                                return Err(format!("{}: value {} outside declared domain", at2, val.label()));
                            }
                        }
                        if let Some((lo, hi)) = spec.bounds {
                            if let Some(v) = val.as_int() {
                                if v < lo || v > hi {
                                    return Err(format!(
                                        "{}: value {} outside declared bounds [{}, {}]",
                                        at2, v, lo, hi
                                    ));
                                }
                            }
                        }
                    }
                    None => {
                        params.push((
                            name.clone(),
                            ParamSpec {
                                kind: k,
                                role: if k == Kind::Integer { Role::Size } else { Role::Enum },
                                bounds: None,
                                domain: match k {
                                    Kind::Bool => Some(vec![ParamValue::Bool(false), ParamValue::Bool(true)]),
                                    Kind::Str => Some(vec![val.clone()]),
                                    _ => None,
                                },
                                moduli: None,
                            },
                        ));
                    }
                }
            }
            cases.push(Case {
                case_id,
                params: pvals,
                expected_digest,
                rng_draws,
            });
        }
        Ok(Manifest {
            suite_id,
            moduli,
            params,
            cases,
        })
    }

    pub fn parse(text: &str) -> Result<Manifest, String> {
        let j = Json::parse(text)?;
        Manifest::from_json(&j)
    }

    pub fn spec(&self, name: &str) -> Option<&ParamSpec> {
        self.params.iter().find(|(n, _)| n == name).map(|(_, s)| s)
    }

    /// Serialize back to `kat-manifest/v1` JSON (canonical field order).
    pub fn to_json(&self) -> Json {
        let mut root = vec![
            ("schema".to_string(), Json::Str(SCHEMA.to_string())),
            ("suite_id".to_string(), Json::Str(self.suite_id.clone())),
        ];
        if self.moduli != DEFAULT_MODULI {
            root.push((
                "moduli".to_string(),
                Json::Arr(self.moduli.iter().map(|m| Json::Int(*m as i64)).collect()),
            ));
        }
        let mut pobj = Vec::new();
        for (name, s) in &self.params {
            let mut o = vec![("kind".to_string(), Json::Str(s.kind.label().to_string()))];
            o.push(("role".to_string(), Json::Str(s.role.label().to_string())));
            if let Some((lo, hi)) = s.bounds {
                o.push(("bounds".to_string(), Json::Arr(vec![Json::Int(lo), Json::Int(hi)])));
            }
            if let Some(d) = &s.domain {
                o.push(("domain".to_string(), Json::Arr(d.iter().map(|v| v.to_json()).collect())));
            }
            if let Some(m) = &s.moduli {
                o.push(("moduli".to_string(), Json::Arr(m.iter().map(|x| Json::Int(*x as i64)).collect())));
            }
            pobj.push((name.clone(), Json::Obj(o)));
        }
        root.push(("params".to_string(), Json::Obj(pobj)));
        let mut carr = Vec::new();
        for c in &self.cases {
            let mut co = vec![("case_id".to_string(), Json::Str(c.case_id.clone()))];
            let p = c
                .params
                .iter()
                .map(|(k, v)| (k.clone(), v.to_json()))
                .collect::<Vec<_>>();
            co.push(("params".to_string(), Json::Obj(p)));
            if let Some(d) = &c.expected_digest {
                co.push(("expected_digest".to_string(), Json::Str(d.clone())));
            }
            if let Some(r) = c.rng_draws {
                co.push(("rng_draws".to_string(), Json::Int(r as i64)));
            }
            carr.push(Json::Obj(co));
        }
        root.push(("cases".to_string(), Json::Arr(carr)));
        Json::Obj(root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"{
      "schema": "kat-manifest/v1",
      "suite_id": "s/v1",
      "params": { "n": { "kind": "integer", "bounds": [1, 64] } },
      "cases": [ { "case_id": "c1", "params": { "n": 8 } } ]
    }"#;

    #[test]
    fn parse_minimal() {
        let m = Manifest::parse(MIN).unwrap();
        assert_eq!(m.suite_id, "s/v1");
        assert_eq!(m.moduli, DEFAULT_MODULI.to_vec());
        assert_eq!(m.cases.len(), 1);
        assert_eq!(m.spec("n").unwrap().bounds, Some((1, 64)));
    }

    #[test]
    fn wrong_schema_rejected() {
        let bad = MIN.replace("kat-manifest/v1", "kat-manifest/v0");
        assert!(Manifest::parse(&bad).is_err());
    }

    #[test]
    fn missing_fields_rejected() {
        assert!(Manifest::parse(r#"{"schema":"kat-manifest/v1","cases":[]}"#).is_err());
        assert!(Manifest::parse(r#"{"schema":"kat-manifest/v1","suite_id":"x"}"#).is_err());
    }

    #[test]
    fn duplicate_case_ids_rejected() {
        let bad = r#"{"schema":"kat-manifest/v1","suite_id":"x","cases":[{"case_id":"a","params":{"n":1}},{"case_id":"a","params":{"n":2}}]}"#;
        let e = Manifest::parse(bad).unwrap_err();
        assert!(e.contains("duplicates"), "{}", e);
    }

    #[test]
    fn infer_kinds_for_undeclared_params() {
        let m = Manifest::parse(
            r#"{"schema":"kat-manifest/v1","suite_id":"x","cases":[{"case_id":"a","params":{"n":4,"tag":"red","flag":true}}]}"#,
        )
        .unwrap();
        assert_eq!(m.spec("n").unwrap().kind, Kind::Integer);
        assert_eq!(m.spec("tag").unwrap().kind, Kind::Str);
        assert_eq!(m.spec("flag").unwrap().role, Role::Enum);
        assert_eq!(m.spec("flag").unwrap().domain.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn kind_mismatch_rejected() {
        let bad = r#"{"schema":"kat-manifest/v1","suite_id":"x","params":{"n":{"kind":"integer"}},"cases":[{"case_id":"a","params":{"n":"oops"}}]}"#;
        assert!(Manifest::parse(bad).is_err());
    }

    #[test]
    fn bounds_violation_rejected() {
        let bad = r#"{"schema":"kat-manifest/v1","suite_id":"x","params":{"n":{"kind":"integer","bounds":[1,10]}},"cases":[{"case_id":"a","params":{"n":11}}]}"#;
        let e = Manifest::parse(bad).unwrap_err();
        assert!(e.contains("outside declared bounds"), "{}", e);
    }

    #[test]
    fn enum_domain_violation_rejected() {
        let bad = r#"{"schema":"kat-manifest/v1","suite_id":"x","params":{"m":{"kind":"integer","role":"enum","domain":[0,1]}},"cases":[{"case_id":"a","params":{"m":7}}]}"#;
        assert!(Manifest::parse(bad).is_err());
    }

    #[test]
    fn modulus_validation() {
        let bad = r#"{"schema":"kat-manifest/v1","suite_id":"x","moduli":[0,4],"cases":[{"case_id":"a","params":{"n":1}}]}"#;
        assert!(Manifest::parse(bad).is_err());
        let ok = r#"{"schema":"kat-manifest/v1","suite_id":"x","moduli":[4,2,4],"cases":[{"case_id":"a","params":{"n":1}}]}"#;
        let m = Manifest::parse(ok).unwrap();
        assert_eq!(m.moduli, vec![2, 4]);
    }

    #[test]
    fn roundtrip_to_json_reparses() {
        let m = Manifest::parse(MIN).unwrap();
        let text = m.to_json().pretty();
        let m2 = Manifest::parse(&text).unwrap();
        assert_eq!(m, m2);
    }

    #[test]
    fn rng_draws_and_digest_optional() {
        let m = Manifest::parse(
            r#"{"schema":"kat-manifest/v1","suite_id":"x","cases":[{"case_id":"a","params":{"n":4},"expected_digest":"aa","rng_draws":6}]}"#,
        )
        .unwrap();
        assert_eq!(m.cases[0].rng_draws, Some(6));
        assert_eq!(m.cases[0].expected_digest.as_deref(), Some("aa"));
    }

    #[test]
    fn stride_requires_bounds() {
        let bad = r#"{"schema":"kat-manifest/v1","suite_id":"x","params":{"s":{"kind":"integer","role":"stride"}},"cases":[{"case_id":"a","params":{"s":8}}]}"#;
        assert!(Manifest::parse(bad).is_err());
    }
}
