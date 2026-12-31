# kat-coverage

**Your goldens all had N % 4 == 0. This crate tells you that before your
competitors' kernels die on it.**

Zero dependencies. The receipt is real: it is the first tool born from a
fuzz-stage kill in our own GPU kernel arena, and its birth-certificate KAT
audits the exact manifest that shipped the bug class.

## The S4 story (why this exists)

The spasim-gpu arena's S4 competition ran a champion-class submission
(`s3-devicepath`) through the full gate: **10/10 golden KATs PASS**, full
cross-scale lattice PASS — then the fuzz stage took **43/50 driver crashes**
(`error: device digest needs 4-aligned canonical size`; first failing case
seed 1159445288, mode 2, **N=1641**, T=237). It was rejected-fuzz despite a
measured 2.4–2.9× throughput win, because a driver crash on a spec-legal N is
a conformance failure.

Why did the goldens miss it? *Every* golden KAT had `N ≡ 0 (mod 4)` — the ten
values were 64, 960, 64, 64, 2048, 4, 512, 64, 128, 960. The suite was
bit-exact and shape-blind. In S5, **both** competing submissions
independently rediscovered the class and passed fuzz 50/50 — the class was
real, the goldens were the hole, and the hole was invisible to any tool that
checks digests but not *shapes*.

`kat-coverage` closes that gap at manifest time. Run `audit` on the S1
`golden-digests.json` and the very first blind finding is:

```
DIM n/cong-mod4              kind=congruence  classes=4 covered=1 blind=3
  BLIND [interior] n ≡ 1 (mod 4): 0/10 cases  fill: n=1 seed=3806882459914341323
  BLIND [interior] n ≡ 2 (mod 4): 0/10 cases  fill: n=2 seed=3448877668230501429
  BLIND [interior] n ≡ 3 (mod 4): 0/10 cases  fill: n=3 seed=1286115131691059577
```

…with `n ≡ 1 (mod 2)` blind one line earlier. That is the whole S4 incident,
named by a tool, before any kernel ran.

## What it does

Given a KAT manifest (`kat-manifest/v1`: suite id + cases of typed params +
optional expected digests + optional RNG stream pins), it enumerates the
**shape classes** the suite could cover across every declared dimension and
reports which are covered and which are **blind** — each blind class with an
exact witness (`n ≡ 1 (mod 4): 0/10 cases`), a severity, and a deterministic
suggested fill (value + derived seed). Dimensions:

| dimension | applies to | classes |
|---|---|---|
| `p/cong-modK` | integer params (size/count/index/stride) | residues 0..K−1, K ∈ {2,4,8,16} (configurable, per-suite or per-param) |
| `p/edges` | size/count params with declared bounds | {0,1,2,3} ∪ {2^j−1, 2^j, 2^j+1} ∪ {lo, hi}, clipped to bounds |
| `p/magnitude` | size/count params with declared bounds | arithmetic quartiles of the range: tiny/small/medium/large |
| `p/align-modK` | stride/pointer params | alignment classes mod {2,4,8,16} |
| `p/values` | enum/string/bool params | declared-domain values never used |
| `suite/rng-pins` | every case | cases that never pin draws-consumed (advisory — the stream-position hazard that a 6-draws-per-entity RNG spec hides from digest-only suites) |

Severity: a blind **interior** class (congruence/magnitude/value) is the
fuzz-stage killer; a blind **edge** is the classic off-by-one class; unpinned
RNG streams are **advisory** — reported loudly, never flipping the verdict.
Scores are basis points per dimension (covered/total, integer math — the
report bytes are canonical on every platform), plus an overall macro-mean.

## What it does NOT prove

This audits the **SUITE**, not the code. `verdict=COVERED` means every
shape class you declared is touched by at least one golden — it does not mean
the goldens are correct, the spec is complete, or the code passes them. It
cannot see classes you did not declare: an integer param without bounds gets
congruence but no edge audit; a string param without a domain gets
observed-only value listing (the auditor never invents values it wasn't told).
Blind spots *between* your declared dimensions (thread-count aliasing,
numeric overflow regimes, cache-state history) are out of scope by design —
kat-coverage is a coverage-of-shape-classes checker, not a test generator.

## Use

```bash
kat-coverage audit --manifest m.json            # text report, exit 0
kat-coverage audit --manifest m.json --json     # kat-coverage-report/v1
kat-coverage audit --manifest m.json --strict   # exit 1 on any blind class (CI gate)
kat-coverage audit --golden-digests g.json      # convert spasim-gpu shape inline
kat-coverage convert --golden-digests g.json    # -> kat-manifest/v1 on stdout
kat-coverage suggest --manifest m.json --fill   # extended manifest closing every blind class
kat-coverage kat                                # self-check vs frozen birth fixture
```

Exit codes (fleet convention): `0` audited/ok — `1` gaps under `--strict` —
`2` usage/IO. Every run ends with a grep-friendly
`RESULT schema=kat-coverage-report/v1 suite=… blind_interior=… verdict=…` line.

CI shape: `kat-coverage audit --manifest kat.json --strict || echo "golden
suite has shape blind spots — fix the suite before trusting the gate"`.

## The golden-digests converter (documented mapping)

For `spasim-gpu-spec/v1`-shaped files (`{spec_version, kats:[…]}`):

| golden-digests | kat-manifest/v1 | metadata |
|---|---|---|
| `spec_version` | `suite_id` | verbatim |
| `kats[].name` | `cases[].case_id` | verbatim |
| `kats[].n` | `params.n` | role `size`, bounds **[1, 4096]** (spec §1: `0 < N <= 4096`) |
| `kats[].ticks` | `params.ticks` | role `size`, bounds [1, u32::MAX] |
| `kats[].u` | `params.u` | role `count`, bounds [1, u16::MAX] (spec §10) |
| `kats[].mode` | `params.mode` | role `enum`, domain [0, 1, 2] (spec mode table) |
| `kats[].batched` | `params.batched` | role enum (bool) (spec §10) |
| `kats[].seed` | `params.seed` | role `seed` — seed congruence is noise; seeds feed the stream-pin report |
| `kats[].final_digest` | `cases[].expected_digest` | verbatim hex |

`rng_draws` is *not* declared by golden-digests, so every stream shows as
unpinned (advisory) — deliberate: the S2 6-draws-per-entity hazard stays
visible instead of silently passing.

## Schemas

- `kat-manifest/v1` — `{schema, suite_id, moduli?, params{name:{kind, role,
  bounds?, domain?, moduli?}}, cases[{case_id, params, expected_digest?,
  rng_draws?}]}`. Params not declared are inferred from first case value
  (integers default to role `size`). Integers are i64; **no floats anywhere**
  (a float param is a hard parse error — float rendering is exactly where
  implementations diverge, and this crate's whole value is frozen bytes).
- `kat-coverage-report/v1` — `{schema, generator, suite_id, case_count,
  dimensions[], summary}`; each dimension lists every class with
  `{label, covered, case_count, severity, witness, fill?}`. Canonical order,
  integer scores. Frozen byte-for-byte as the birth certificate
  (`tests/fixtures/birth-report.json`, sha256 `691afcac…`).
- `kat-coverage-suggest/v1` — `{schema, suite_id, add_cases[], pins[],
  extended_manifest}` from plain `suggest`.

Fill values are deterministic: first-in-class smallest in bounds (congruence/
alignment), the edge itself, bucket midpoint, the unused domain value; derived
seeds are top-62 bits of FNV-1a over `kat-coverage/<suite>/<dim>#<label>`.
`suggest --fill` output re-audits to `verdict=COVERED` with zero advisory —
that closure property is a KAT on the REAL manifest, not just a promise.

## Prior art

Our scan (2026-12-31) found **no** golden-coverage auditor in the
kernel-competition toolchain: KernelBench-class arenas, GPU-MODE leaderboards,
and OKC-style eval harnesses gate on KAT pass/fail and fuzz/holdout, but none
publishes a shape-class coverage audit of the golden suite itself, and
crates.io has nothing adjacent to `kat-coverage` (name-check receipt in the
fleet log). Label: scan-outcome, not certainty — absence of evidence from one
afternoon's search. Complementary tools exist for *execution* coverage
(llvm-cov etc.); nothing we found maps *input-shape-class* coverage of
digest-pinned suites.

## Lineage

Built on the SuperInstance spasim-gpu spike: S1 goldens
(`golden-digests.json`, sha256 `cba162f6…` — the same bytes this crate embeds
as its birth fixture), S4 arena verdict (`s3-devicepath` REJECTED_FUZZ, tape
seq=2), S5 verdict (both competitors pass 50/50 on the class). House style:
zero-dep, KAT-frozen expected outputs, exit-code convention shared with
eval-seal / jcs-float / write-witness.

## License

MIT OR Apache-2.0.
