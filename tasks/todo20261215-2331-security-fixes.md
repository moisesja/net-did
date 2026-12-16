# Four pre-existing security fixes on the NetCrypto 2.0 branch (PR #167)

Created 2026-12-15 23:31. Branch `chore/dependency-upgrades-netcrypto-2.0` (PR #167, issue #165). The owner chose to fix these in this branch and PR. They were found by the round-1 trust-boundary red-team pass, reproduced on `main` and on the branch, and are not caused by the upgrade.

Approved by the owner 2026-12-15, including fix 1 as written (refuse case-variant JWK member names).
Fix 3's upstream root cause is filed as moisesja/dataproofs-dotnet#100 (bug, priority: high), at the owner's request.

## Spec basis (fetched 2026-12-15)

- **did:key v0.9**, Signature Method Creation Algorithm step 3: "If the first character of multibaseValue is not the multibase header listed for the multicodecValue, an `invalidDid` error MUST be raised, so that each public key has exactly one `did:key` value." Every key type NetDid supports is listed with header `z`. Only the ML-DSA and SLH-DSA codecs use `u`, and NetDid does not support them.
- **Peer DID** (`spec/core.md`, "Method Specific Identifier" and "Method 2" ABNF): `transform = "z"`, `encnumbasis = 46*BASE58BTC`. "The transform is base58, represented by the multibase prefix z."
- **Controlled Identifiers v1.0** §2.2.2 Multikey: for the defined key types the value "MUST then be encoded using the base-58-btc alphabet … and then prepended with the base-58-btc Multibase header (`z`)". Implementations "will raise errors" for a header not in the table.
- **RFC 7517** §4: member names MUST be unique, and unrecognized members "MUST be ignored". The RFC never makes names case-insensitive. Microsoft.IdentityModel's `JsonWebKey` reads names case-insensitively. A wrong-case name such as `"X"` is therefore an extension that conforming consumers ignore, but NetDid reads it as `x`. Refusing such names is a local hardening policy, not an RFC requirement; document it that way.
- **Data Integrity**: each proof member NetDid's verifier models is a string, set or map when present, never `null`. A conforming `eddsa-jcs-2022` verifier hashes the proof configuration as received, including a `null` member, so it rejects a proof with an injected `null`.

## Plan

- [x] 1. **JWK member names** (`DidDocumentSerializer.JsonWebKeyConverter.FromJson`). Before `new JsonWebKey(json)`, enumerate the `publicKeyJwk` member names and throw `JsonException` if either holds:
      - two names are equal under `OrdinalIgnoreCase`;
      - a name matches a JWK parameter IdentityModel reads (`kty use key_ops alg kid x5u x5c x5t x5t#S256 crv x y d n e k p q dp dq qi oth`) case-insensitively but not exactly.

      This applies to every DID document deserialization (did:peer:4, did:webvh state, `DidDocumentSerializer.Deserialize`), and each method maps `JsonException` at its own boundary.
      Tests: `x`+`X`, `crv`+`Crv`, a lone `X`, `KTY`, extension `foo`+`FOO`, and a normal JWK as control. Run them through the serializer and through did:peer:4 resolution, and show that the attack key no longer verifies.
- [x] 2. **did:ethr attribute degrade** (`EthrDocumentBuilder.cs` ~262). Add `CryptographicException` to the per-attribute skip filter, so one off-curve secp256k1 attribute is dropped instead of making the whole DID `internalError`.
      Tests: uncompressed off-curve; uncompressed `x ≥ p`; a compressed invalid `x`; a valid attribute next to a hostile one still appears; extend `BrickProbeTests`.
- [x] 3. **Null proof members** (did:webvh). Refuse JSON `null` for the 12 members DataProofsDotnet models (`id`, `cryptosuite`, `created`, `expires`, `verificationMethod`, `proofPurpose`, `challenge`, `domain`, `nonce`, `previousProof`, `@context`, `proofValue`). Do this in log-entry proofs (`LogEntrySerializer.ParseProofObject` → `FormatException` → `invalidDidLog`) and in witness proofs (`DataIntegrityProofValue.FromDuplicateFreeJson`, which already rejects a null `previousProof`). Update and Deactivate over such a log then throw `FormatException` (their existing parse-boundary contract for a malformed proof, issue #101) instead of republishing the unsigned member. Extension members keep their null values: DataProofs preserves them, so the signature already covers them.
      Tests: each member as null, in a log proof and in a witness proof; Update and Deactivate over an injected log; the untouched fixture resolves as control.
- [x] 4. **Multibase header must be `z`.** Check the first character before `Multibase.Decode` at:
      - `DidKeyMethod` resolve → `invalidDid`;
      - did:peer numalgo 0 and 2 resolve → `invalidDid`;
      - did:peer:4 long form → `invalidDid`;
      - `DefaultVerificationMethodResolver` Multikey path → `FormatException`, its documented malformed-Multikey contract.

      did:peer:2 Create with a non-`z` signer key is then refused by its own resolution. Update the numalgo 2 compression comment and tests.
      Tests: `u`, `b`, `B`, `k` variants at each site, with `z` controls.
- [x] 5. **Docs.** CHANGELOG `[Unreleased]` → a `### Security` entry per fix, naming the newly refused inputs. Update the PRD where it describes these rules. Update the README test counts.
- [x] 6. **`net-did-verify` gate.** Forced restore, 0-warning build, full suite with per-project counts, W3C 233/233, 5 samples, DIF vector replay compared with the previous run, diff check.
- [x] 7. **`adversarial-review`.** One focused agent on the four fixes. Its prompt names the real repo path as off-limits for every command, not just git writes. Check `git ls-remote` for `main` AND the branch before and after.
- [ ] 8. Commit, push the PR branch (fast-forward), update PR #167's description. Stop before merge.

## Upstream

Fix 3's root cause is in DataProofsDotnet: `JcsCryptosuite.VerifyProof` hashes its re-serialized proof model, which drops `null` members, not the proof as received. It affects 1.0.0–2.1.0 and both JCS suites. A repro against the published packages is in moisesja/dataproofs-dotnet#100. NetDid's fix closes the hole for did:webvh only.

## Review

Commits: `13aa69a` (the four fixes), `098880f` (round-6 bypasses closed), and a final commit (round 7).

Contract corrections against the plan (followed the existing code contracts):
- Update/Deactivate over a log with a null proof member throw `FormatException`, the existing malformed-proof
  contract (#101), not `LogChainValidationException`.
- A did:peer:4 document whose JWK fails the new checks resolves `notFound` with no document, the existing
  contract for an undecodable did:peer:4 document (#145).
- A witness proof with a null member fails `did-witness.json` parsing (`witnessValidationFailed`), the existing
  rule for a malformed witness proof. It does not merely "not count".

Fail-first evidence (each new test run against the code before its fix):

| Fix | New cases | Failed before |
|---|---|---|
| JWK names (round 1) | 7 | 6 (the control passes) |
| JWK nesting / `ToUpperInvariant` (round 6) | 9 | 9 (7 serializer + 2 did:peer:4) |
| did:ethr off-curve secp256k1 | 3 | 2 (a compressed invalid x was already skipped) |
| did:ethr OKP/Multikey before encoding | 5 | 5 |
| Multibase `z` only | 17 | 17 |
| did:peer:2 canonical service block | 1 | 1 |
| Null proof members | 19 | 13 (`id`/`created` were already refused) + the new witness-file case |

JWK defense in depth: with the name pre-check disabled, the read-as-written invariant alone refuses every
key-substitution case; only the `foo`/`FOO` extension collision needs the pre-check.

Verification (final): forced restore with no warnings; 0-warning Release build; Core 844, Key 79, Peer 163,
WebVh 759, Ethr 597, DI 28, W3C 233/233, Ethr integration 11 (+7 opt-in), 2,714 total; 5 samples exit 0; DIF
did:webvh vectors identical to `main`; `git diff --check` clean.

Adversarial round 6 (13aa69a): bypass of fix 1 (IdentityModel nesting via `keys`/`priv`/`pub`/`ſ`), the
did:peer:2 service-block alias, the did:ethr oversized/wrong-length OKP and Multikey values, and the witness
wording. All fixed in 098880f. Not broken: Unicode lookalikes other than U+017F; JSON-escaped names; nested
null members; other multibase decode sites; did:ethr secp256k1 exception types. The remote was unchanged
after the agent.

Adversarial round 7 (098880f): no bypass of the round-6 fixes; all 14 round-6 bypass assertions now fail as
intended. Fixed (fail-first against 098880f):
- did:peer:2 identifiers outside the ABNF (another separator after `2`, empty elements, a trailing `.`) were
  aliases; now `invalidDid` (9 cases). Element order is not enforced: the ABNF allows any order.
- did:ethr built keys for `did/pub/` names outside ethr-did-resolver's grammar, which the reference counts but
  ignores; now counted but not a key (5 cases), so `#delegate-N` numbering still matches.
Corrected docs: the `priv`/`pub` rationale (IdentityModel consumes the exact names into AKP properties NetDid
neither checks nor writes); a JSON `null` for a modeled JWK parameter is refused; did:peer:2 is not canonical at
the JSON level; did:ethr interop divergence for dropped keys; BLS12-381 Multikeys are length-checked only;
witness wording on the historical-metadata path; a misplaced doc comment in `EthrDocumentBuilder`.
Accepted as is: JWKs with `pub`/`priv` (AKP, ML-DSA) are refused, since NetDid does not support them and 4.1.0
silently dropped their key on re-serialization. The two round-7 fixes were not re-attacked by a separate agent.
The remote was unchanged after every agent.

Verdict: clean, with the note above.
