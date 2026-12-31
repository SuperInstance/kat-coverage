# Changelog — kat-coverage

## 0.1.0 (2026-12-31)

First release. Born from the spasim-gpu S4 fuzz-stage rejection
(`s3-devicepath`: 10/10 goldens PASS with every `N ≡ 0 (mod 4)`, then 43/50
driver crashes at N=1641) and the S5 verdict (both competitors independently
rediscovered the class; 50/50 fuzz).

- `kat-manifest/v1` input schema (structured typed params, bounds, domains,
  RNG stream pins) with strict validation; documented converter for
  `spasim-gpu-spec/v1` `golden-digests.json`.
- Shape-class audit engine: congruence mod {2,4,8,16} (configurable), size
  edges {0,1,2,3,2^j±1,bounds}, magnitude quartiles, stride/pointer alignment
  classes, enum/string/bool value coverage, RNG stream pins.
- `kat-coverage-report/v1`: per-class covered/blind + exact witnesses,
  severity (interior/edge/advisory), deterministic fills (value + derived
  FNV-1a seed), basis-point scores, canonical bytes (integer math only).
- CLI: `audit` (`--json`, `--strict`), `convert`, `suggest` (`--fill`), `kat`
  self-check; exit codes 0/1/2 per fleet convention.
- KAT suite: REAL S1 golden-digests audit byte-frozen as the birth
  certificate (names `n ≡ 1 (mod 4): 0/10 cases`); fill-closure on the real
  manifest; synthetic suites for full-coverage / single-case / enum-never-
  used / edge-only / 0-1-2-edges / alignment-stride-blind.
- Zero dependencies; MIT OR Apache-2.0.
