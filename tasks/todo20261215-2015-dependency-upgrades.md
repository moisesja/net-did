# Dependency upgrades: NetCrypto 2.0.0, NetCid 1.7.0, DataProofsDotnet.Core 2.1.0, and the rest

Created 2026-12-15 20:15. Issue: #165 (DataProofsDotnet follow-up: #166). Branch: `chore/dependency-upgrades-netcrypto-2.0` (from `origin/main` @ `db27c90`).

## Research (done before planning, in throwaway copies under the session scratchpad; repo untouched)

### Target versions

| Package | Now | Target | Kind | Notes |
|---|---|---|---|---|
| NetCrypto | 1.9.1 | **2.0.0** | major | Released 2026-12-15. Removes `IKeyStore`, `InMemoryKeyStore`, `KeyStoreSigner`; signer and JWK behavior changes |
| NetCid | 1.6.0 | **1.7.0** | minor | Additive (`Multihash.EncodeBase58Btc`), AOT/trim fixes, JCS hardening. Missing from `dotnet list --outdated` only because the search index lags; it is on nuget.org |
| DataProofsDotnet.Core | 1.4.0 | **2.1.0** | major (2.0.0) + minor | 2.0 changes RDFC/bbs-2023 (net-did uses only `eddsa-jcs-2022`); 2.1 refuses some JCS inputs (`@context: null` document, options `@context` over a document without one) |
| Microsoft.Extensions.* (5 packages) | 10.0.14 | **10.0.16** (recommended) or 11.0.1 | patch / major | See decision D1 |
| Microsoft.IdentityModel.Tokens | 8.23.0 | 8.25.0 | minor | |
| Microsoft.SourceLink.GitHub | 10.0.403 | **10.0.405** (recommended) or 11.0.101 | patch / major | See decision D2 |
| Microsoft.NET.Test.Sdk | 18.11.0 | 18.13.0 | minor (test only) | |
| Microsoft.CodeAnalysis.CSharp | 5.9.0 | 5.13.0 | minor (test only) | |
| xunit.v3.mtp-off | 4.0.2 | 4.0.4 | patch (test only) | |
| xunit.runner.visualstudio | 4.0.1 | 4.0.2 | patch (test only) | |
| coverlet.collector | 10.1.0 | 10.1.1 | patch (test only) | |
| Testcontainers | 4.16.0 | 4.17.0 | minor (test only) | |
| AwesomeAssertions 9.6.0, NSubstitute 6.2.0 | — | already latest | | |

### Trial-build results (all bumps applied, D1 = 10.0.16, D2 = 10.0.405)

- **Build:** one compile error: `tests/NetDid.Core.Tests/KeyStore/InMemoryKeyStoreTests.cs` (15 tests of NetCrypto's removed
  `InMemoryKeyStore`). All `src/` and `samples/` compile unchanged.
- **Tests:** the bumped copy fails 5 tests; baseline `main` is fully green.
  - `DefaultVerificationMethodResolverTests.Issue152_WrongLengthJwk_ThrowsForLength` ×4. NetCrypto 2.0's
    `JwkConverter.ExtractPublicKey` now rejects wrong-length OKP keys itself (`"The X25519 public key cannot be 64 bytes."`),
    before net-did's own check at `DefaultVerificationMethodResolver.cs:58`. The documented #152 contract
    (`ArgumentException`) still holds; only the test's message assertion depends on net-did's wording.
  - `Issue109UnobservedTaskTests.Issue109_TokenIgnoringHangingReceipt_StillCannotOutliveWriteDeadline` failed once under
    full-solution load. It passed 8/8 when the Ethr project ran alone, on both builds. The test gives the entire update a
    250 ms wall-clock `WriteDeadline` and asserts that the transaction was broadcast (`InFlight` has one entry). NetCrypto 2.0's
    `KeyPairSigner.SignDigestAsync` now adds a recovery check before broadcast. Repeated full-suite runs: bumped 1/9 failed,
    baseline 0/4 failed. This is a low-rate wall-clock flake in the test design, which the extra signing work plausibly makes
    slightly more likely. It is not a functional regression. The failure message was not captured; reproduce it under load before
    fixing.
- **Low-S (pre-existing, for the adversarial pass).** `TransactionPipeline.RecoverSigner` checks only length and
  recovery. NetCrypto 2.0 documents that "recovery alone also accepts the high-S twin" and tells callers to also check
  `S ≤ n/2`. No `src/` check for this exists. A caller-supplied HSM signer that returns high-S would produce a transaction
  that mainnet rejects (EIP-2). Confirm or refute this in step 9; if confirmed, fix it on this branch.
- **Binary compatibility (lesson #144).** DataProofsDotnet.Core 2.1.0 was compiled against NetCrypto **1.7.1**. A
  System.Reflection.Metadata scan of every NetCrypto type and member reference in its IL checks each one by name and
  decoded signature. All 7 type and 12 member references resolve in NetCrypto 2.0.0. Controls: the same scan against 1.7.1
  finds 0 missing references, and baseline `NetDid.Core.Tests.dll` against 2.0.0 flags the 9 removed `InMemoryKeyStore`
  members. NetCrypto 2.0.0 and DataProofs 2.1.0 also resolve every NetCid reference in 1.7.0.
- **Determinism.** NetCrypto 2.0 no longer promises RFC 6979 from `IRecoverableDigestSigner`. net-did signs once per write,
  checks recovery against the expected sender (`TransactionPipeline.cs:248`, `DidEthrMethod.cs:1401`), and derives the
  local transaction hash from that one signature. Nothing re-signs or compares signature bytes.
  `EthereumTransactionTests.cs:63` relies on determinism, but in the `Secp256k1Recoverable.Sign` primitive, which stays
  deterministic.

## Decisions for the owner

- **D1 — Microsoft.Extensions line.** Recommended: **10.0.16**. net-did targets `net10.0` (LTS), NetCrypto 2.0.0
  itself depends on the 10.0.x line, and a library floor of 11.0.1 would force every consumer onto the .NET 11 (STS)
  package line. Option: 11.0.1 (also supports net10.0).
- **D2 — SourceLink.** Recommended: **10.0.405** (matches the 10.0.x SDK band in `global.json`). Option: 11.0.101.
- **D3 — Release classification (recorded, not acted on).** net-did's public API exposes NetCrypto types (`ISigner`,
  `IRecoverableDigestSigner`, `KeyType`, `KeyPair`). A consumer that uses NetCrypto's key store through net-did, or that
  has another package compiled against NetCrypto 1.x key-store types, breaks on upgrade. The CHANGELOG entry says so and
  recommends that the next release be a **major** version (5.0.0). No `NetDidVersion` bump on this branch.

## Plan

- [x] 1. `git fetch origin main`; `git checkout --no-track -b chore/dependency-upgrades-netcrypto-2.0 origin/main`.
- [x] 2. `Directory.Packages.props`: apply the target versions above (with D1/D2 as decided). Update the crypto comment if needed.
- [x] 3. Replace `tests/NetDid.Core.Tests/KeyStore/InMemoryKeyStoreTests.cs`. Its 15 tests re-test NetCrypto's store
      semantics, which NetCrypto owns and tests. Replace them with tests at net-did's real seam: a key store signer
      driving a DID operation. Keep the count close by covering:
      - did:webvh Create, then Update, with `UpdateKey` = `KeyInstanceSigner` from `CapableInMemoryKeyStore`. The proof
        verifies on resolve.
      - did:ethr Update (emulator) with a secp256k1 `KeyInstanceSigner` as the `IRecoverableDigestSigner` controller key.
      - Stale instance: delete and recreate under the same alias. The old signer fails with `KeyNotFoundException`, and
        the DID operation publishes nothing.
      - The README "Key Store" snippet, verbatim, as a compile-and-run test so the docs cannot drift again.
      Place each test in the project that already references the method (WebVh.Tests, Ethr.Tests). The Core.Tests
      count drops by 15 and the method projects gain; the ledger in the review section records it.
- [x] 4. `DefaultVerificationMethodResolverTests.Issue152_WrongLengthJwk_ThrowsForLength`: assert the documented
      contract (`ArgumentException`) instead of net-did's wording, which NetCrypto now pre-empts. Keep net-did's
      post-extraction length check as defense-in-depth and note in a comment that NetCrypto ≥ 2.0 checks first.
      The Multikey-path message test stays (it still hits net-did's own check).
- [x] 5. Issue109 deadline test: if the repeated runs show it is flaky, fix it on this branch (memory: fix every finding).
      Replace the 250 ms wall-clock race with a deterministic trigger: expire the deadline after the broadcast is
      observed (for example, have the hung receipt start the deadline), so the test asserts the same evidence
      without depending on scheduler timing. Keep the test name (lesson PR #163).
- [x] 6. Docs: migrate every key-store mention from the removed 1.x layer to `ICapableKeyStore` /
      `CapableInMemoryKeyStore` / `KeyInstanceSigner`:
      - `README.md` lines 15, 27, the "Key Store" section (~941), and the interfaces table (~1035).
      - `SECURITY.md` lines 43–44.
      - `NetDidPRD.md` ~570, ~743–775 (`KeyStoreSigner` code), and §11.1–11.4. Also remove the `FileSystemKeyStore` row
        in §11.2, which was never implemented (pre-existing drift).
- [x] 7. `CHANGELOG.md` `[Unreleased]`: a Security/Changed entry per package with the consumer-visible effects:
      - NetCrypto 2.0: the key-store removal and migration pointer; JWK length errors now come from NetCrypto; recovery
        verified in `KeyPairSigner`; the signer determinism note.
      - DataProofs 2.x: JCS inputs it now refuses; RDFC/bbs-2023 changes do not apply to net-did.
      - NetCid 1.7.0.
      - The "update the family together" note: DataProofsDotnet.Legacy/Jose/Rdfc go to 2.1.0, and any package
        compiled against NetCrypto 1.x key-store types needs a NetCrypto 2.0 build.
      - The D3 major-release recommendation.
- [x] 8. `net-did-verify` gate: 0-warning Release build; per-project test counts; W3C conformance 100%; all 5 samples
      exit 0; `git diff --check`. Also:
      - the WebVhVectors replay (`tools/NetDid.Tools.WebVhVectors`, existing suite clone) on baseline and on the
        branch, reporting per-field deltas (memory: webvh wire-format blind spot);
      - the ethr integration suite with `NETDID_ETHR_INTEGRATION=1` if Docker is running (it is not running now:
        report as not run, or the owner starts Docker).
- [x] 9. `adversarial-review` skill. Every agent prompt forbids git writes. Then check `git ls-remote origin main` is
      still `db27c90`. Probes to include:
      - DataProofs 2.1's new refusals at the webvh trust boundary (`"@context": null` in a log entry's state, `@context`
        in proof options, a disposed-document path) map to `invalidDidLog` and leak no raw exception;
      - NetCrypto 2.0's new JWK/EC refusals and strict DER through `DefaultVerificationMethodResolver`;
      - the `KeyInstanceSigner` stale-instance behavior in the did:ethr write path, including what was broadcast;
      - the low-S check on caller-supplied recoverable signatures (NetCrypto: "recovery alone also accepts the high-S twin").
- [x] 10. Commit, `git push -u origin chore/dependency-upgrades-netcrypto-2.0`, open the PR, and **stop before merge**.

## Review

Approved 2026-12-15 with D1 = Microsoft.Extensions 10.0.16 and D2 = SourceLink 10.0.405.

### Commits (local branch `chore/dependency-upgrades-netcrypto-2.0`)

- `5f730a1` chore(deps): the upgrade, the test and doc migration (steps 2–7).
- `f4d4568` fix: the round-1 adversarial findings (below).
- `b886b0c` fix: the round-2 adversarial findings (below).
- Final commit: the round-3 finding, the issue references, this review and `tasks/lessons.md`.

### Verification (final code)

- `dotnet restore --force`: no NuGet warnings. `main` reports NU1903 for `Microsoft.Bcl.Cryptography` 10.0.2
  (GHSA-jhxf-6qff-p2jg, through IdentityModel.Tokens 8.23.0); the branch resolves 10.0.16. The step-8 gate builds
  with `--no-restore`, which is why the first pass missed it.
- Release build: 0 warnings, 0 errors.
- Tests, all green, against the `main` baseline:

  | Project | main | branch |
  |---|---|---|
  | NetDid.Core.Tests | 826 | 828 |
  | NetDid.Method.Key.Tests | 72 | 72 |
  | NetDid.Method.Peer.Tests | 135 | 141 |
  | NetDid.Method.WebVh.Tests | 713 | 740 |
  | NetDid.Method.Ethr.Tests | 579 | 581 |
  | NetDid.Extensions.DependencyInjection.Tests | 28 | 28 |
  | NetDid.Tests.W3CConformance | 233 | 233 |
  | NetDid.Method.Ethr.IntegrationTests | 11 (+7 opt-in) | 11 (+7 opt-in) |
  | **Total passing** | **2597** | **2634** |

  Core: −15 removed `InMemoryKeyStoreTests` (they tested NetCrypto's removed type), +3 README example tests,
  +14 JWK width cases (replacing the 2-case version).
- W3C conformance 233/233; only the report timestamp changed and was restored.
- Samples: all 5 exit 0.
- DIF did:webvh vectors (suite f792ce4): identical to `main` on 5f730a1, f4d4568 and b886b0c — 88 happy-path
  (73 accepted, 15 rejected), 21 negative (all rejected, 11 exact code matches). This is the known divergence
  baseline in `tasks/webvh-vector-divergence.md`.
- `git diff --check` clean. `origin/main` still `db27c90` after every agent pass.
- Not run: `NETDID_ETHR_INTEGRATION=1` real-EVM suite (Docker not running on this machine).
- Binary compatibility: IL metadata scan (controls: 0 missing against 1.7.1; the removed `InMemoryKeyStore` flagged
  in a 1.9.1-built assembly). DataProofsDotnet.Core 2.1.0, DidComm.Core 1.5.1 and ZcapLd.Core/AspNetCore 6.0.1
  resolve every NetCrypto reference in 2.0.0. DidComm.Adapters.NetDid 1.5.1 does not (it uses `IKeyStore`).

### Deadline tests (step 5)

Baseline failure message (captured with a 300 ms delay injected before signing): `InFlight` empty, the deadline
fired before dispatch. The first conversion delivered the deadline inside the dependency call; the round-1 review
showed that it then never exercised "fires while a wait is pending" and that two count-preserving mutations got past
it. The final version starts the write, waits for the named checkpoint, asserts the run is pending, then delivers
the deadline (the Issue160 pattern). Mutation results on the final tests:

| Mutation | Result |
|---|---|
| receipt wait ignores the token after dispatch (M5c) | Issue109 test fails |
| `AwaitAsync` and the resolver wrap ignore the token after dispatch (M7) | post-write read-back test fails |
| raw await on the receipt (no observed wait) | Issue109 test hangs (detected) |
| 300 ms before signing | all 4 pass (the old versions: 3 fail) |

### Adversarial review, round 1 (three agents: trust boundaries; crypto/signing/binary compat; tests and docs)

Fixed on this branch (each verified fail-first where it is a code change):

- did:webvh returned a log its own resolver rejects when the signer signs with a different key than it advertises
  → verify each created proof under the entry's key (`SignerProofCheckTests`).
- did:webvh cancellation depended on the signer once NetCrypto's `KeyPairSigner` started checking the token
  → check the token before signing (`WriteCancellationTests`; Create fails first with a pre-cancelled token,
  Update/Deactivate with a token cancelled after validation).
- did:peer:2 refused a valid uncompressed EC signer key that did:peer:0 accepts → re-encode compressed
  (`Numalgo2UncompressedKeyTests`).
- The resolver's own JWK length check had no coverage → one shared guard, covered through the Multikey path.
- The deadline tests (above); the webvh stale-signer test could pass on a dictionary miss (log read hoisted, alias
  asserted); the README example test was a copy (now checks the README block).
- JWK width change wider than documented (trimmed, zero-padded `y`, empty; P-521 rate) → CHANGELOG and a 14-case
  test, whose refused cases fail against 1.9.1.
- Docs: DidComm.Adapters.NetDid ≤ 1.5.1 incompatibility; Microsoft.Bcl.Cryptography advisory; `AddNetDid()`'s new
  BBS registrations; complete DataProofs package list; low-S wording (outer transaction only); KeyPairSigner
  mismatch message; `CreateSignerAsync` is typed `ISigner` (cast for did:ethr); `GenerateAsync` returns
  `KeyMutationResult`; stale delete returns `Deleted = false`; signer-fault types in did:ethr; two stale PRD
  snippets (§13.3, Appendix A.3); duplicate `var signer` in PRD §4; README test counts.

Refuted or by design: did:ethr keeping `ArgumentException`/`OperationCanceledException`/`HttpRequestException`
types from a signer (`CreateTrustedExceptionCarrier` preserves them deliberately; docs now say so); high-S outer
signatures (normalized before encoding); the inner meta-transaction signature (ERC-1056 `ecrecover` accepts both
forms; no relayer gas at risk); determinism dependence (a random-nonce signer lands direct and relayed writes);
DataProofs 2.1 JCS refusals reachable from net-did (31 injections, all mapped to `invalidDidLog` /
`witnessValidationFailed`); NetCid 1.7.0 hash changes (28 hostile JCS inputs, identical hashes and exceptions).

Findings outside this change's subsystems were reported to the maintainer out of band.

### Adversarial review, round 2 (the round-1 trust checks)

Confirmed and fixed in `b886b0c`, each fail-first against `f4d4568`:

- The proof check re-read `MultibasePublicKey`, so a signer whose key rotated during signing, or whose getter
  changed between reads, passed it and produced a log the resolver rejects. Now the key is read once per write
  and that value names the key everywhere and drives the check.
- Create called the signer before validating the advertised key (issue #145 rule). Now a key that is not an
  Ed25519 Multikey is refused before signing in Create and in pre-rotation Deactivate, with the resolver's
  `updateKeys` rule. Update was already covered by its ordinal membership check against validated keys.
- A wrong-length signature escaped as DataProofsDotnet's `ProofGenerationException`; now
  `CryptoVerificationException`, like a signature that does not verify.
- numalgo 2 compression gave different DIDs for one key in non-base58btc encodings. Now only base58btc input is
  rewritten; other encodings behave exactly as before.

Not broken: the check throws only `ArgumentException` or `CryptoVerificationException`; non-Ed25519 keys are
refused on both sides; no existing workflow breaks; cancellation types unchanged; a 2,500-input differential over
numalgo 2 changed only the valid uncompressed keys; the resolver refactor keeps messages byte-identical.

### Adversarial review, round 3 (the round-2 delta)

None of the round-2 fixes broke. One pre-existing defect, fixed and verified fail-first: a signer whose `SignAsync`
returns a null signature or a null task escaped from DataProofsDotnet as `NullReferenceException` in Create,
Update and Deactivate. The cryptosuite now signs through a private adapter that reports the snapshotted key
(so the suite never re-reads the caller's getters) and turns missing output into `CryptoVerificationException`.

Not broken: `MultibasePublicKey` read exactly once per write; no signer call for a key the resolver refuses
(including pre-rotation Update, via `ValidateUpdateKeys` on the declared keys); no valid write newly refused
(pre-rotation, witnesses, watchers, path and port DIDs); the new `ProofGenerationException` mapping catches
only signer faults, because the entry already passed JCS during hashing; numalgo 2 outcomes identical to the
previous code over 2,526 inputs apart from the valid base58btc uncompressed keys.

Accepted as is: a committed non-Ed25519 key is reported as `LogChainValidationException` by pre-rotation Update
(declared-keys validation) and as `ArgumentException` by Create and pre-rotation Deactivate; all three refuse
before signing.

Verdict: clean.
