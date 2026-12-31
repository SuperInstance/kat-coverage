//! Converter: spasim-gpu-style `golden-digests.json` → `kat-manifest/v1`.
//!
//! Documented mapping (spasim-gpu-spec/v1 → kat-coverage dimensions):
//!
//! | golden-digests field | manifest param        | role / metadata                        |
//! |--------------------|-----------------------|----------------------------------------|
//! | `spec_version`     | `suite_id`            | verbatim                               |
//! | `kats[].name`      | `cases[].case_id`     | verbatim                               |
//! | `kats[].n`         | `params.n`            | role `size`, bounds [1, 4096] (spec §1: 0 < N <= 4096) |
//! | `kats[].ticks`     | `params.ticks`        | role `size`, bounds [1, u32::MAX] (spec: ticks is u32; >0 observed) |
//! | `kats[].u`         | `params.u`            | role `count`, bounds [1, u16::MAX] (spec §10: U is u16) |
//! | `kats[].mode`      | `params.mode`         | role `enum`, domain [0, 1, 2] (spec mode table) |
//! | `kats[].batched`   | `params.batched`      | role `enum` (bool domain) (spec §10)   |
//! | `kats[].seed`      | `params.seed`         | role `seed` — congruence of seeds is noise; seeds feed the stream-pin report |
//! | (absent)           | `cases[].rng_draws`   | NOT declared by golden-digests — the auditor reports every stream unpinned (the S2 6N-draws hazard stays visible) |
//! | `kats[].final_digest` | `cases[].expected_digest` | verbatim hex                     |
//!
//! Params NOT present in a case (never in practice) would be omitted, not
//! defaulted: the auditor counts observed values only.

use crate::json::Json;
use crate::manifest::{Kind, Manifest, ParamSpec, ParamValue, Role, SCHEMA};

/// Shape the converter recognizes: `{spec_version, kats: [{name, seed, mode,
/// n, ticks, u, batched, final_digest, ...}]}`. Extra fields are ignored.
pub fn golden_digests_to_manifest(root: &Json) -> Result<Manifest, String> {
    let spec_version = root
        .get("spec_version")
        .and_then(|v| v.as_str())
        .ok_or("golden-digests: missing string field 'spec_version'")?
        .to_string();
    let kats = root
        .get("kats")
        .and_then(|v| v.as_arr())
        .ok_or("golden-digests: missing array field 'kats'")?
        .to_vec();
    if kats.is_empty() {
        return Err("golden-digests: 'kats' is empty — nothing to audit".to_string());
    }

    let params = vec![
        (
            "n".to_string(),
            ParamSpec { kind: Kind::Integer, role: Role::Size, bounds: Some((1, 4096)), domain: None, moduli: None },
        ),
        (
            "ticks".to_string(),
            ParamSpec {
                kind: Kind::Integer,
                role: Role::Size,
                bounds: Some((1, u32::MAX as i64)),
                domain: None,
                moduli: None,
            },
        ),
        (
            "u".to_string(),
            ParamSpec { kind: Kind::Integer, role: Role::Count, bounds: Some((1, u16::MAX as i64)), domain: None, moduli: None },
        ),
        (
            "mode".to_string(),
            ParamSpec {
                kind: Kind::Integer,
                role: Role::Enum,
                bounds: None,
                domain: Some(vec![ParamValue::Int(0), ParamValue::Int(1), ParamValue::Int(2)]),
                moduli: None,
            },
        ),
        (
            "batched".to_string(),
            ParamSpec {
                kind: Kind::Bool,
                role: Role::Enum,
                bounds: None,
                domain: Some(vec![ParamValue::Bool(false), ParamValue::Bool(true)]),
                moduli: None,
            },
        ),
        (
            "seed".to_string(),
            ParamSpec { kind: Kind::Integer, role: Role::Seed, bounds: None, domain: None, moduli: None },
        ),
    ];

    let mut cases = Vec::with_capacity(kats.len());
    for (i, k) in kats.iter().enumerate() {
        let at = format!("kats[{}]", i);
        let name = k
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or(format!("{}: missing string field 'name'", at))?
            .to_string();
        let mut pv: Vec<(String, ParamValue)> = Vec::with_capacity(6);
        for (field, required) in [("seed", true), ("mode", true), ("n", true), ("ticks", true), ("u", true)] {
            match k.get(field).and_then(|v| v.as_int()) {
                Some(v) => pv.push((field.to_string(), ParamValue::Int(v))),
                None if required => return Err(format!("{}: missing integer field '{}'", at, field)),
                None => {}
            }
        }
        match k.get("batched") {
            Some(Json::Bool(b)) => pv.push(("batched".to_string(), ParamValue::Bool(*b))),
            Some(_) => return Err(format!("{}.batched must be a bool", at)),
            None => {}
        }
        let expected_digest = k.get("final_digest").and_then(|v| v.as_str()).map(|s| s.to_string());
        cases.push(crate::manifest::Case {
            case_id: name,
            params: pv,
            expected_digest,
            rng_draws: None, // golden-digests declares no draws-consumed pins
        });
    }

    Ok(Manifest { suite_id: spec_version, moduli: crate::manifest::DEFAULT_MODULI.to_vec(), params, cases })
}

/// Parse + convert in one step.
pub fn golden_digests_text_to_manifest(text: &str) -> Result<Manifest, String> {
    let j = crate::json::Json::parse(text)?;
    golden_digests_to_manifest(&j)
}

/// The converter's own schema id for the manifest it emits (documents that
/// the mapping is spec-pinned, not guessed).
pub fn converter_id() -> String {
    format!("{}←spasim-gpu-spec/v1", SCHEMA)
}
