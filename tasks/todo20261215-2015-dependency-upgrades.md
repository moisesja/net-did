# Dependency upgrades: NetCrypto 2.0.0, NetCid 1.7.0, DataProofsDotnet.Core 2.1.0, and the rest

Created 2026-12-15 20:15. Branch: `chore/dependency-upgrades-netcrypto-2.0` (from `origin/main` @ `db27c90`).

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

- [ ] 1. `git fetch origin main`; `git checkout --no-track -b chore/dependency-upgrades-netcrypto-2.0 origin/main`.
- [ ] 2. `Directory.Packages.props`: apply the target versions above (with D1/D2 as decided). Update the crypto comment if needed.
- [ ] 3. Replace `tests/NetDid.Core.Tests/KeyStore/InMemoryKeyStoreTests.cs`. Its 15 tests re-test NetCrypto's store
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
- [ ] 4. `DefaultVerificationMethodResolverTests.Issue152_WrongLengthJwk_ThrowsForLength`: assert the documented
      contract (`ArgumentException`) instead of net-did's wording, which NetCrypto now pre-empts. Keep net-did's
      post-extraction length check as defense-in-depth and note in a comment that NetCrypto ≥ 2.0 checks first.
      The Multikey-path message test stays (it still hits net-did's own check).
- [ ] 5. Issue109 deadline test: if the repeated runs show it is flaky, fix it on this branch (memory: fix every finding).
      Replace the 250 ms wall-clock race with a deterministic trigger: expire the deadline after the broadcast is
      observed (for example, have the hung receipt start the deadline), so the test asserts the same evidence
      without depending on scheduler timing. Keep the test name (lesson PR #163).
- [ ] 6. Docs: migrate every key-store mention from the removed 1.x layer to `ICapableKeyStore` /
      `CapableInMemoryKeyStore` / `KeyInstanceSigner`:
      - `README.md` lines 15, 27, the "Key Store" section (~941), and the interfaces table (~1035).
      - `SECURITY.md` lines 43–44.
      - `NetDidPRD.md` ~570, ~743–775 (`KeyStoreSigner` code), and §11.1–11.4. Also remove the `FileSystemKeyStore` row
        in §11.2, which was never implemented (pre-existing drift).
- [ ] 7. `CHANGELOG.md` `[Unreleased]`: a Security/Changed entry per package with the consumer-visible effects:
      - NetCrypto 2.0: the key-store removal and migration pointer; JWK length errors now come from NetCrypto; recovery
        verified in `KeyPairSigner`; the signer determinism note.
      - DataProofs 2.x: JCS inputs it now refuses; RDFC/bbs-2023 changes do not apply to net-did.
      - NetCid 1.7.0.
      - The "update the family together" note: DataProofsDotnet.Legacy/Jose/Rdfc go to 2.1.0, and any package
        compiled against NetCrypto 1.x key-store types needs a NetCrypto 2.0 build.
      - The D3 major-release recommendation.
- [ ] 8. `net-did-verify` gate: 0-warning Release build; per-project test counts; W3C conformance 100%; all 5 samples
      exit 0; `git diff --check`. Also:
      - the WebVhVectors replay (`tools/NetDid.Tools.WebVhVectors`, existing suite clone) on baseline and on the
        branch, reporting per-field deltas (memory: webvh wire-format blind spot);
      - the ethr integration suite with `NETDID_ETHR_INTEGRATION=1` if Docker is running (it is not running now:
        report as not run, or the owner starts Docker).
- [ ] 9. `adversarial-review` skill. Every agent prompt forbids git writes. Then check `git ls-remote origin main` is
      still `db27c90`. Probes to include:
      - DataProofs 2.1's new refusals at the webvh trust boundary (`"@context": null` in a log entry's state, `@context`
        in proof options, a disposed-document path) map to `invalidDidLog` and leak no raw exception;
      - NetCrypto 2.0's new JWK/EC refusals and strict DER through `DefaultVerificationMethodResolver`;
      - the `KeyInstanceSigner` stale-instance behavior in the did:ethr write path, including what was broadcast;
      - the low-S check on caller-supplied recoverable signatures (NetCrypto: "recovery alone also accepts the high-S twin").
- [ ] 10. Commit, `git push -u origin chore/dependency-upgrades-netcrypto-2.0`, open the PR, and **stop before merge**.

## Review

(to be filled in after implementation)
