# DEVLOG — kat-coverage 0.1.0 (witnessed decisions & negatives)

1. **The pretty-printer emitted `]` where it meant `}`** (witnessed negative,
   caught by the round-trip KAT `pretty_is_stable_reparse`, 2026-12-31):
   both the object and array closers were written `\n{}]` — the object branch
   emitted a bracket instead of a brace. Six tests failed with
   "expected ',' or '}'". The JSON round-trip KAT is what made
   the one-character slip impossible to ship. House lesson repeated: freeze
   bytes, then compare bytes.

2. **EDGE_CAP was unreachable at 256** (witnessed negative): a full i64
   range enumerates {2^j−1, 2^j, 2^j+1} for j ≤ 62 ≈ 192 edge candidates,
   so the 256 cap never fired and the `size_edges_capped` test asserted a
   fiction. Cap lowered to 128; a second KAT now pins that u32-scale bounds
   (the realistic worst case, ~105 candidates) never truncate — the cap is
   the safety net for i64-scale declared ranges only.

3. **String params without a declared domain were unrepresentable**
   (witnessed design miss): the parser defaulted non-integer params to
   role enum + domain-required, contradicting the engine's documented
   observed-only mode ("the auditor does not invent values it was not
   told"). Fixed: declared `string` with no domain → `values-observed`
   dimension (all observed classes, blind never); `bool` gets the
   {false,true} domain auto-declared.

4. **Integer-only JSON, no floats anywhere** (decision): the report's value
   is byte-frozen expectations; float rendering is exactly where
   implementations diverge (jcs-float was *born* from that). A float in a
   manifest is a hard parse error with a message naming the reason, rather
   than a silently normalized double.

5. **Seed congruence is noise — seeds feed the pin report instead**
   (decision): auditing `seed % 4` classes would drown the real findings
   (the golden seeds 3237998081..90 are consecutive!). Role `seed` gets no
   shape dimensions; seed-bearing cases still show as unpinned streams
   unless they declare `rng_draws`.

6. **Advisory never flips the verdict** (decision): unpinned RNG streams are
   the S2 hazard and must be LOUD (10/10 advisories on the real manifest),
   but verdict/strict stay about shape classes so existing fully-covered
   suites gate clean. Documented in schema and README.

7. **Fill closure is checked by re-auditing, not by argument** (decision):
   `suggest --fill` re-audits the working suite after every accepted case
   (suites are tiny; O(n²) is free) so a fill that incidentally closes other
   classes prunes later duplicate cases, and the KAT `fill_closure_real…`
   asserts the REAL manifest closes to blind_total=0 after fills+pins.
   Fill `rng_draws=1` values are explicitly placeholders — the true
   draws-consumed per golden is spec knowledge the auditor cannot know, so
   the README says "replace with the true count".

8. **no_std split skipped for 0.1.0** (same call as eval-seal #6): the
   engine is already alloc-only in practice (no fs/time/floats in
   audit/json/sha256), but the CLI glues std::env; a `no_std` feature is
   mechanical in 0.2 once someone asks.

9. **Birth report embeds the generator version** (decision): frozen fixture
   bytes include `"generator": "kat-coverage 0.1.0"`, so any renderer
   change across versions forces an explicit re-freeze + CHANGELOG note
   rather than silent drift under a bumped version string.
