//! kat-coverage — the golden-suite shape-class auditor.
//!
//! Bit-exact KAT suites can be blind to whole *shape classes* of legal input:
//! the spasim-gpu S4 arena's ten golden KATs all had `N ≡ 0 (mod 4)`, so a
//! 4-alignment kernel bug passed every golden and died only in fuzz (43/50
//! driver crashes at N=1641). This crate audits a KAT manifest
//! (`kat-manifest/v1`) across declared dimensions — congruence mod k, size
//! edges, magnitude buckets, alignment of stride/pointer params, enum/string
//! value coverage, RNG stream pins — and reports blind classes with exact
//! witnesses and deterministic gap-fill suggestions
//! (`kat-coverage-report/v1`).
//!
//! Coverage of shape classes is NOT correctness: the auditor audits the
//! suite, not the code. See the README for the S4 story and limits.
//!
//! ## Library tour
//!
//! - [`manifest`] — `kat-manifest/v1` types + strict parsing/validation.
//! - [`audit`] — the engine: `audit(&Manifest) -> AuditReport` (integer math
//!   only, deterministic bytes).
//! - [`report`] — canonical JSON (`--json`) + grep-friendly text rendering.
//! - [`convert`] — documented mapping from spasim-gpu `golden-digests.json`
//!   to `kat-manifest/v1`.
//! - [`suggest`] — deterministic greedy gap-fill (`suggest --fill`).
//! - [`selfcheck`] — the `kat` command: embedded birth-certificate fixtures.
//!
//! Zero dependencies. The audit core uses only `Vec`/`String`/integer math
//! (no filesystem, no time, no floats), so a `no_std` (alloc) split of
//! `audit`/`json`/`sha256` is mechanical in 0.2.

pub mod audit;
pub mod convert;
pub mod json;
pub mod manifest;
pub mod report;
pub mod selfcheck;
pub mod sha256;
pub mod suggest;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
