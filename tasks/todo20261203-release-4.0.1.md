# NetDid 4.1.0 release

## Context

Four issues started in milestone `4.0.1`. On December 3, 2026, the maintainer moved them to `4.1.0` because issue #137 adds public metadata properties. On December 4, the maintainer included #158, #159, and #160 in the same release. Use one issue orchestrator per issue, preserve the stack, and validate external review findings against source and specifications before the merge gate. [Milestone 4.1.0](https://github.com/moisesja/net-did/milestone/10)

| Issue | Assessment | Acceptance |
| --- | --- | --- |
| [#137](https://github.com/moisesja/net-did/issues/137) | Medium. `DidWebVhMethod.cs:497` projects only common fields even though the verified log already supplies the SCID and version ordinal. The [did:webvh v1.0 read algorithm](https://identity.foundation/didwebvh/v1.0/#read-resolve) lists SCID metadata and defines the log's version ordinal. | Expose `scid` and integer `versionNumber` for the selected validated version in resolution metadata, its dereferencing projection, and the interop harness. Check latest and historical versions. This issue covers metadata output. Portability remains outside the supported scope documented in the PRD. |
| [#138](https://github.com/moisesja/net-did/issues/138) | Medium. `DidWebVhMethod.cs:500` suppresses `updated` for genesis. The did:webvh v1.0 example includes equal `created` and `updated` at version 1. | Set `updated` for the selected genesis and retain existing selector and timestamp serialization behavior. |
| [#139](https://github.com/moisesja/net-did/issues/139) | Medium. The broad resolver catch masked invalid identifiers, and review found gaps in the URL mapper's method grammar. | Validate the published SCID, host, port, and path before fetching. Return `invalidDid` for mapping failures and test that they make no fetch. Preserve the missing-log and transport classifications. Document stricter validation and bounded diagnostics. |
| [#152](https://github.com/moisesja/net-did/issues/152) | Security hardening. `DefaultVerificationMethodResolver.cs:26–39` returns Multikey bytes after decoding. PR #153 already pins NetCrypto 1.9.1 and hardens the embedded-key DID methods. | Validate Multikey length and points with NetCrypto before returning key material. Check invalid encodings and representative valid keys through the public resolver. Keep validation failures consistent with the existing JWK contract. |
| [#158](https://github.com/moisesja/net-did/issues/158) | `DidWebVhMethod` already builds effective parameters from the validated log but omits watcher, TTL, witness, and portability metadata. did:webvh v1.0 requires active watcher metadata and defines watcher/witness state by the last valid log entry. [Read and metadata](https://identity.foundation/didwebvh/v1.0/#read-resolve) | Expose typed metadata and its JSON and dereferencing forms. Use decimal strings for TTL and witness threshold. Report `watchers` and `witness` from the last authenticated log entry, including historical resolution. Preserve the selected document and prefix artifacts. Verify inheritance, replacement, clearing, defaults, and historical results. Document selected TTL and portability policy and the limits of relocation support. |
| [#159](https://github.com/moisesja/net-did/issues/159) | `DefaultDidUrlDereferencer` forwards `versionId` and `versionTime`, so `versionNumber` silently falls through to the latest version. [did:webvh version selection](https://identity.foundation/didwebvh/v1.0/#read-resolve) | Support a positive did:webvh ordinal through resolution options and DID URL dereferencing. Include the selector in the resolution cache key. Return an explicit error for malformed, duplicate, or conflicting selectors and `notFound` for a valid absent ordinal. Validate the selected prefix and test historical results through public APIs. |
| [#160](https://github.com/moisesja/net-did/issues/160) | The existing did:ethr completed-task regression uses a sleep and timer-driven cancellation. A concurrent run issued 1,000 mocked calls where the test expected one, and the serial rerun passed. | Use deterministic time or cancellation to distinguish delayed timer delivery from a missed resolver checkpoint. Fix the resolution deadline if the test demonstrates a production gap. Preserve caller cancellation and prove no additional mocked log request starts after expiry. |

## Plan and status

### Original four issues

- [x] Confirm the original milestone, baseline, and specification target. Obtain the implementation-plan approval.
- [x] Implement the four fixes with fail-first regressions, documentation, and changelog updates. Complete `net-did-verify` and independent defensive review before opening the four PRs.
- [x] Merge #137 via [PR #154](https://github.com/moisesja/net-did/pull/154) after external approval and CI.
- [x] Merge #138 via [PR #155](https://github.com/moisesja/net-did/pull/155) after external approval and CI.
- [x] Merge #139 via [PR #156](https://github.com/moisesja/net-did/pull/156) after external approval and CI.
- [x] Sync [PR #157](https://github.com/moisesja/net-did/pull/157) for #152 with `main` and pass CI on `f60895c`.
- [x] Address external review of #157 and obtain approval on `c7a6477` after CI.
- [x] Merge #157. The maintainer merged it at `6b39dc8`, and GitHub closed #152.

### Added 4.1.0 issues

- [x] Confirm with the maintainer that #158, #159, and #160 ship in 4.1.0.
- [x] Assess the added reports against current source and did:webvh v1.0. Record the acceptance criteria above.
- [x] Approve the expanded implementation plan under `net-did-fix`. The maintainer approved it on December 4, 2026.
- [x] Implement and verify #158, push its branch, and open [PR #161](https://github.com/moisesja/net-did/pull/161). Include the pinned offline DIF replay and public metadata tests.
- [x] Implement and verify #159, push its branch, and open [PR #162](https://github.com/moisesja/net-did/pull/162). Cover cache isolation and historical dereferencing, and exercise selector semantics with the pinned vector harness.
- [x] Implement and verify #160, push its branch, and open [PR #163](https://github.com/moisesja/net-did/pull/163). Record deterministic fail-first evidence and rerun the deadline tests and full Release gate.
- [x] Sync [PR #161](https://github.com/moisesja/net-did/pull/161) to `main` after #157 and pass CI on `4a00687`.
- [x] Confirm the open milestone contains only #158, #159, #160 and their corresponding PRs.
- [x] Merge [PR #161](https://github.com/moisesja/net-did/pull/161) into `main` and confirm #158 closed.
- [x] Sync [PR #162](https://github.com/moisesja/net-did/pull/162) to `main` at `8d76fa4`. The verified source tree is identical to `665d1b4`.
- [x] Confirm GitHub CI passed on #162 revision `8d76fa4`.
- [x] Confirm the maintainer merged [#162](https://github.com/moisesja/net-did/pull/162) at `4c8f07e`, closing #159.
- [x] Sync [PR #163](https://github.com/moisesja/net-did/pull/163) to `main` at `e973a55`. The verified source tree and #160 patch are unchanged.
- [x] Confirm #163 passed CI and the maintainer merged it at `239587c`, closing #160.

### Release and publication

- [x] Confirm all seven issue PRs merged and GitHub shows zero open issues in milestone 4.1.0.
- [x] Prepare `chore/release-4.1.0` from `main` at `b75eb35`, set `NetDidVersion` to 4.1.0, and stamp the changelog for December 4, 2026.
- [x] Run the Release gate, repeat local Anvil verification, and inspect the six NuGet packages at version 4.1.0.
- [x] Confirm the maintainer merged [release PR #164](https://github.com/moisesja/net-did/pull/164) at `27aa0bd` after CI passed. The merged tree matches the verified release branch.
- [x] Verify 4.1.0 on `main` and push the annotated `v4.1.0` tag on `27aa0bd`.
- [ ] Confirm the publish workflow succeeded and all six NuGet versions are available. [Publish workflow](https://github.com/moisesja/net-did/actions/runs/47461059941)

### Issue #35 verification

- [x] Confirm that [#35](https://github.com/moisesja/net-did/issues/35) is closed as completed and that the targeted method specification is did:webvh v1.0.
- [x] Confirm the tagged NetDid 1.1.2 source advertised `did:webvh:1.0` and used SHA-256. It omitted the multihash digest-length byte, included a multibase prefix, and published `1-<SCID>` for genesis. NetDid 2.2.0 contains the #95 fix. Current Create uses JCS and a complete SHA-256 multihash encoded in bare base58btc, then computes a separate genesis entry hash for `1-<entryHash>`. NetDid exposes no SCID hash or encoding option. The DIF replay verified the encoding against independent v1.0 implementations. [Hash fix #95](https://github.com/moisesja/net-did/issues/95), [DIF verification](https://github.com/moisesja/net-did/issues/35#issuecomment-5381684402), [did:webvh v1.0](https://identity.foundation/didwebvh/v1.0/#scid-generation-and-verification)

## Files expected to change

| Area | Expected files |
| --- | --- |
| did:webvh | Resolver, typed metadata, version options, dereferencer, cache key, resolver tests, and the offline vector harness |
| Multikey | Core verification-method resolver, focused Core tests |
| did:ethr | Completed-task deadline test, with resolver checkpoint changes if the deterministic test identifies a production gap |
| Documentation | PRD, changelog, and public usage documentation where relevant |
| Release | `Directory.Build.props` and `CHANGELOG.md` |

## Review

Initial baseline `0348fa6` matches remote `main`, has `NetDidVersion` set to `4.0.0`, and remote `v4.0.1` does not exist. The unreleased changelog already records the NetCrypto upgrade and stricter validation for malformed key material. Verify the remote baseline and tag availability again before publishing.

After refreshing the NuGet assets, baseline verification passed with zero build warnings and errors. All 2,360 enabled tests passed, including 233 W3C conformance tests. The seven opt-in real-EVM cases skipped as expected. All five offline samples exited zero. The test and sample runs used macOS crypto services outside the sandbox.

### Issue #137

[PR #154](https://github.com/moisesja/net-did/pull/154) covers verified `scid` and `versionNumber` in the typed metadata, property dictionary, and DIF replay. Both focused cases failed against the baseline and passed with the fix. A clean Release run passed 2,362 enabled tests, including 233 W3C tests, and all five samples. The seven opt-in EVM cases skipped. Independent defensive review completed. A concurrent run hit one existing did:ethr deadline test, which passed in the unchanged serial run. The pinned DIF replay matched all 73 expected SCIDs and 58 expected ordinals. [GitHub CI passed](https://github.com/moisesja/net-did/actions/runs/47251589121).

### Issue #138

[PR #155](https://github.com/moisesja/net-did/pull/155) sets `updated` for genesis and retains selected-version semantics and timestamp serialization. Both new cases failed on the predecessor and passed with the fix. Independent review prompted an update to an existing historical-resolution assertion and a clarification in the README. Release verification passed 2,364 enabled tests, including 233 W3C tests, and all five samples with zero build warnings and errors. Seven opt-in EVM cases skipped.

### Issue #139

[PR #156](https://github.com/moisesja/net-did/pull/156) maps URL-mapper input validation to `invalidDid` before the fetch. Four cases returned `notFound` on the predecessor and pass with `invalidDid` and zero fetches after the fix. Missing-log and transport controls passed. Release verification passed 2,369 enabled tests, including 233 W3C tests, and all five samples with zero build warnings and errors. Seven opt-in EVM cases skipped. Independent defensive review completed.

### Issue #152

[PR #157](https://github.com/moisesja/net-did/pull/157) checks decoded Multikey length and supported public points before returning bytes. Fifteen malformed fixtures failed against the predecessor, while eight valid-key controls passed. All 23 pass with the fix. Independent review prompted one additional on-curve validation coverage case, included in those totals. Release verification passed 2,392 enabled tests, including 233 W3C tests, and all five samples with zero build warnings and errors. Seven opt-in EVM cases skipped.

### Release gate

The four PRs are stacked in order #154, #155, #156, #157. The original #154 head passed remote CI on `main`. The other PRs passed local verification and await a `main` base for their CI checks.

### Issue #137 external review round 1

The reviewer identified gaps in the contract documentation, test coverage, tracking, and proposed patch version. The public additions call for a minor release under [SemVer §7](https://semver.org/spec/v2.0.0.html#spec-item-7). The maintainer chose 4.1.0 for the full stack. Filed [#158](https://github.com/moisesja/net-did/issues/158) for the remaining did:webvh metadata, [#159](https://github.com/moisesja/net-did/issues/159) for version ordinal selection, and [#160](https://github.com/moisesja/net-did/issues/160) for the intermittent did:ethr test. [External review](https://github.com/moisesja/net-did/pull/154#pullrequestreview-6182225907)

Commit `c0e260f` documents the numeric interop extension, aligns creation metadata with genesis resolution, and adds tests for deactivation, historical selection, dereferencing, and unset fields. The revised branch passed 2,367 enabled tests and all five offline samples with zero build warnings and errors. Seven opt-in EVM cases skipped. GitHub CI passed and the external reviewer approved the revised head. The follow-ups have bug labels and #158 tracks the Core model shape for `witness`. [Review response](https://github.com/moisesja/net-did/pull/154#issuecomment-7399328111), [CI](https://github.com/moisesja/net-did/actions/runs/47254205330), [External approval](https://github.com/moisesja/net-did/pull/154#pullrequestreview-6182315964)

### Integrated 4.1.0 stack after review

Normal merge commits synchronized the review update through #155 at `187a282`, #156 at `119643c`, and #157 at `3c3d925`. The integrated build completed with zero warnings and errors, 2,397 enabled tests passed, and all five offline samples exited zero. Seven optional EVM cases skipped. Stack, parent, and working-tree diff checks passed.

| Suite | Passed |
| --- | ---: |
| Core | 772 |
| Key | 72 |
| Peer | 135 |
| WebVh | 617 |
| Ethr | 529 |
| DependencyInjection | 28 |
| W3C conformance | 233 |
| Ethr integration gate | 11 |

The maintainer merged #154 at `bd28f9f` on December 3, 2026, which closed #137. GitHub retargeted #155 to `main`. A normal branch update produced the same tracked tree at `af4e333` and triggered GitHub CI, which passed. #155 is the next review and merge gate. [Merged PR](https://github.com/moisesja/net-did/pull/154), [Next PR](https://github.com/moisesja/net-did/pull/155), [CI](https://github.com/moisesja/net-did/actions/runs/47255114560)

### Issue #138 external review round 1

The reviewer confirmed the resolver's genesis timestamp comes from a validated entry. The review identified inaccurate specification framing, asymmetric create metadata, missing coverage, and a stale DIF vector report. Keep historical `updated` tied to the selected validated entry, document the difference from a literal did:webvh historical reading and generic W3C genesis omission, align creation with genesis resolution, and rerun the pinned external vectors. Preserve the stacked branch history and record the requested squash merge for #155. [External review](https://github.com/moisesja/net-did/pull/155#issuecomment-7399629393)

Commit `cb830ee` aligns creation with genesis resolution, adds coverage across both historical selectors and full-document dereferencing, and documents the `Updated is null` migration. The offline DIF replay reduced missing `updated` fields from 25 to zero. Timestamp disagreements rose from one to two because the Rust version-1 vector reports the last entry time. Both heads accepted 73 of 88 happy-path replays with zero exact matches, and rejected all 21 negative vectors. The refreshed report records those residual differences. Release verification passed with zero build warnings and errors, 2,373 enabled tests including 233 W3C tests, and all five samples. Seven optional EVM tests skipped. GitHub CI passed on `cb830ee`. [Review response](https://github.com/moisesja/net-did/pull/155#issuecomment-7399767524), [CI](https://github.com/moisesja/net-did/actions/runs/47257092553)

Synced the review update through #156 `ed41afe` and #157 `5456f30`. The refreshed #156 report shows nine exact negative error-code matches, up from one, with all 21 rejected. The combined stack passed 2,401 enabled tests and all five offline samples with zero build warnings and errors. Seven opt-in EVM cases skipped. [#156](https://github.com/moisesja/net-did/pull/156), [#157](https://github.com/moisesja/net-did/pull/157)

The reviewer approved `cb830ee` and independently reproduced the committed DIF report. The maintainer merged #155 at `9f9f50c` on December 3, 2026, closing #138. Retargeted #156 to `main` and published a normal branch sync at `d64b7e1`. The sync preserves the prior verified feature tree and leaves only #139 changes in the comparison against `main`. GitHub CI passed on `d64b7e1`. [External approval](https://github.com/moisesja/net-did/pull/155#issuecomment-7400123352), [#156 CI](https://github.com/moisesja/net-did/actions/runs/47259863474)

### Issue #139 external review round 1

The reviewer verified the mapping exception boundary and found that the mapper still accepts identifiers outside the method grammar. The maintainer chose to enforce the full grammar in #156 before the 4.1.0 release. [External review](https://github.com/moisesja/net-did/pull/156#pullrequestreview-6182752929), [did:webvh method-specific identifier](https://identity.foundation/didwebvh/v1.0/#method-specific-identifier)

- [x] Enforce the SCID shape and multihash, DNS and port grammar, and encoded path rules before any fetch. Share the location validation with Create and validate only published SCIDs at public transformation entry points.
- [x] Keep the resolver's classification scoped to mapping, sanitize the warning, and document the caller-visible validation change and the error-details follow-up in #123.
- [x] Add fail-first tests for the expanded validation and conforming controls, rerun the pinned offline DIF replay and full Release gate, and obtain defensive review.
- [x] Push the revision, document the review disposition in the PR and task notes, and sync the verified #157 base.

Published #156 head `b668593` after a warning-free Release build, 2,407 enabled tests (650 WebVh, 233 W3C), seven default EVM skips, and all five offline samples. Independent defensive review confirmed the validation boundary and compatibility notes. The pinned offline replay rejected all 21 negative vectors and improved exact error-code matches from 9 to 11. The 73 accepted and 15 rejected happy-path outcomes were unchanged. [Updated PR](https://github.com/moisesja/net-did/pull/156), [CI run](https://github.com/moisesja/net-did/actions/runs/47265990051)

GitHub CI passed on #156 head `b668593`. #157 was synced at `63bea98` and its integrated Release run passed all 2,430 enabled tests and five offline samples, with seven default EVM skips. The release awaits #156 external re-review and merge, followed by #157. [CI result](https://github.com/moisesja/net-did/actions/runs/47265990051), [Synced #157](https://github.com/moisesja/net-did/pull/157)

### Issue #139 external review round 2

The reviewer confirmed the identifier-validation blocker was resolved. The maintainer accepted the stricter validation in 4.1.0 and withdrew the compatibility finding. Add bounded warning context with a library-owned reason, test the resolver's public-IP rejection with a mocked transport, and exercise the existing internationalized host cases after percent decoding. Note the platform IDNA compatibility limitation and make the vector report's pre-fetch rejections explicit where practical. [Re-review](https://github.com/moisesja/net-did/pull/156#pullrequestreview-6183284409), [Review update](https://github.com/moisesja/net-did/pull/156#issuecomment-7401454025)

Published revision `2d7b0f6` with an encoded DID field capped at 256 characters and a fixed mapping reason. Added the mocked public IPv4 cases and percent-encoded IDNA coverage. The generated vector report identifies the two committed-log replays rejected before the resolver's file-client call. The 88 happy-path outcomes, 21 negative rejections, and 11 exact negative-code matches are unchanged. Independent defensive review passed. The Release build had zero warnings and errors, 2,412 enabled tests passed including 655 WebVh and 233 W3C, seven optional EVM cases skipped, and all five offline samples passed. [PR](https://github.com/moisesja/net-did/pull/156), [CI](https://github.com/moisesja/net-did/actions/runs/47268861384)

GitHub CI passed on `2d7b0f6`. #157 was synchronized at `5a75376` and all 2,435 enabled tests and five offline samples passed on the integrated stack. Seven optional EVM cases skipped. Both PRs report a clean merge state. #156 awaits external re-review. [#156 CI](https://github.com/moisesja/net-did/actions/runs/47268861384), [#157](https://github.com/moisesja/net-did/pull/157)

The reviewer approved `2d7b0f6`. The maintainer merged #156 at `44fe254` on December 4, 2026, closing #139. GitHub retargeted #157 to `main`. The maintainer confirmed that #158, #159, and #160 are also in release scope. [External approval](https://github.com/moisesja/net-did/pull/156#pullrequestreview-6190773090), [Milestone](https://github.com/moisesja/net-did/milestone/10)

Synced #157 with `main` at feature head `f60895c`. The complete tracked tree is identical to the integrated Release-verified `5a75376` tree, and the PR diff contains only #152. GitHub CI passed. External review remains pending. [#157](https://github.com/moisesja/net-did/pull/157), [CI](https://github.com/moisesja/net-did/actions/runs/47356230619)

### Issue #152 external review round 1

The reviewer confirmed the Multikey validation and found that NetCrypto 1.9.1 can return a wrong-length Ed25519 or X25519 JWK from `ExtractPublicKey`. Add the same length gate to both branches. Document the existing decode `FormatException` contract on the interface and in public docs, and state the length-only behavior for 25519 keys. Cover both JWK curves, both no-key results, malformed encoding, and rejection of uncompressed EC bytes in Multikey. Refresh exact-head verification and verify GitHub's closing link to #152 after updating the PR body. Preserve the branch history for its downstream stack and record the requested squash merge. [External review](https://github.com/moisesja/net-did/pull/157#pullrequestreview-6190982817)

Published `c7a6477` with the JWK length guard, exception documentation, and branch coverage. All four new malformed JWK cases failed against `f60895c`, and the 37 baseline controls passed. All 41 focused cases now pass. The Release build had zero warnings and errors, 2,453 enabled tests passed including 233 W3C, seven opt-in EVM cases skipped, and all five offline samples passed. GitHub confirms #152 as a closing issue for the PR. CI passed on `c7a6477`. [Updated PR](https://github.com/moisesja/net-did/pull/157), [Exact-head CI](https://github.com/moisesja/net-did/actions/runs/47365354511)

External re-review approved `c7a6477` after independently reproducing the test and exception behavior. Retitled #157 to cover both Multikey and JWK before the requested squash merge. [Approval](https://github.com/moisesja/net-did/pull/157#pullrequestreview-6191706445)

### Added scope kickoff

Started #158 after receiving implementation-plan approval and synchronized it to #157 revision `c7a6477`. Opened #161 at `3225e15` after 2,467 enabled tests, zero build warnings and errors, and five passing offline samples. Seven optional EVM cases skipped. The pinned DIF replay accepted 73 of 88 happy-path cases and rejected all 21 negative cases, with 11 expected error codes. The report records the metadata representation differences. Started #159 from the opened #161 branch. [#161](https://github.com/moisesja/net-did/pull/161)

Opened #162 at `811f624` on #161. All 14 public DID URL cases demonstrated the baseline behavior and passed with the ordinal selector. The integrated Release build had zero warnings and errors, 2,491 enabled tests passed, seven opt-in EVM cases skipped, and all five samples passed. The pinned DIF harness now exercises the real selector and its acceptance and error-code totals stayed the same. Independent defensive review passed. Started #160 from the opened #162 branch. [#162](https://github.com/moisesja/net-did/pull/162)

Opened #163 at `5fd65df` on #162. Five deterministic fail-first tests demonstrated resolver work continuing when the elapsed deadline passed before timer delivery. The fix checks elapsed time around RPC calls and before success. A separate deterministic pending-RPC test verifies timer cancellation. The final Release build had zero warnings and errors, 2,492 enabled tests passed including 233 W3C conformance tests, seven opt-in EVM cases skipped, and all five offline samples passed. Independent defensive review and diff checks passed. [#163](https://github.com/moisesja/net-did/pull/163)

The maintainer merged #157 at `6b39dc8` on December 4, 2026, closing #152. GitHub retargeted #161 to `main`. The remaining stack is #161 → #162 → #163. The release PR and tag await these merges. [Merged #157](https://github.com/moisesja/net-did/pull/157)

Synced #161 with `main` at `4a00687`. Its tree matches the prior Release-verified `3225e15` tree exactly. GitHub CI passed, #158 is configured to close on merge, and external review is pending. [#161 CI](https://github.com/moisesja/net-did/actions/runs/47369483770)

### Issue #158 external review round 1

The maintainer chose the did:webvh v1.0 rule for historical `watchers` and `witness`. The resolver will project them from the last controller- and witness-authenticated log entry while retaining the selected DID document, version, TTL, portability policy, and exposed log prefix. Reuse the resolution-local verification budget and preserve a verified historical result when later entries fail. [External review](https://github.com/moisesja/net-did/pull/161#pullrequestreview-6192178673), [Method metadata rules](https://identity.foundation/didwebvh/v1.0/#read-resolve)

- [x] Confirm the maintainer's choice to use last-valid `watchers` and `witness`.
- [x] File the maintainer-approved upstream report on witness threshold and TTL fixture types. [DIF test-suite issue #28](https://github.com/decentralized-identity/didwebvh-test-suite/issues/28)
- [x] Cover active and deactivated tails, a valid intermediate entry, cumulative witness coverage, invalid or unavailable tail proof material, and historical dereferencing.
- [x] Align JSON naming with the shared Core metadata conventions. Cover Update and Deactivate validation, repeated `portable: true`, and report the TTL compatibility boundaries.
- [x] Run the Release gate, pinned DIF replay, and independent defensive review on #161 revision `c0623a1`.
- [x] Push #161 revision `c0623a1` and verify the remote head.
- [x] Confirm GitHub CI on the updated head. [Passing CI run](https://github.com/moisesja/net-did/actions/runs/47374038039)
- [x] Sync #162 to `c0623a1`, verify the ordinal selector, and push `5bc52ab`.
- [x] Sync #163 to `5bc52ab`, verify the full stack, and push `0ed26c5`.
- [ ] Obtain external re-review on #161 and proceed through the three maintainer merge gates.

Revision `c0623a1` passed 2,485 enabled Release tests, including 233 W3C cases. Seven opt-in EVM cases skipped. All 29 focused did:webvh cases and five offline samples passed, with zero build warnings and errors. The pinned DIF replay still accepts 73 of 88 happy-path cases and rejects all 21 negative cases, with 11 expected error codes.

#162 revision `5bc52ab` passed 56 focused tests with zero build warnings and errors. The pinned DIF report remained byte-for-byte identical while exercising the ordinal selector. [#162](https://github.com/moisesja/net-did/pull/162)

The integrated #163 revision `0ed26c5` passed 2,510 enabled Release tests (Core 795, Key 72, Peer 135, WebVh 706, Ethr 530, Dependency Injection 28, W3C 233, and Ethr Integration 11). Seven opt-in EVM cases skipped. All five offline samples exited zero. The Release build and diff checks passed with zero warnings and errors. GitHub confirmed all three published heads and reported them mergeable at their respective bases. The revised #161 awaits external re-review. No remote `v4.1.0` tag exists. [#163](https://github.com/moisesja/net-did/pull/163)

### Issue #158 external review round 2

Medium severity. The selected-prefix call in `DidWebVhMethod.cs:374–375` limits proof candidates to the selected entry. The tail pass already supports later proofs. did:webvh v1.0 lets a later published entry's proof meet an earlier requirement and expects controllers to prune old proofs. A historical lookup can therefore fail against a specification-conforming witness file. [External re-review](https://github.com/moisesja/net-did/pull/161#pullrequestreview-6192589356), [Witness verification rules](https://identity.foundation/didwebvh/v1.0/#verifying-witness-proofs-during-resolution)

- [x] Confirm the selected-version and last-valid metadata discrepancy against source and v1.0.
- [x] Approve the round-two implementation plan. The maintainer approved it on December 4, 2026.
- [x] Add public fail-first cases for a pruned witness file and the rotated-policy example. Cover proof evidence from a missing or controller-invalid entry, and the existing verified-prefix behavior under a one-proof budget.
- [x] Keep the selected entry's controller validation and witness policy. Use proofs on later entries only through the contiguous, same-DID, controller-validated prefix. Reuse the witness session, verification budget, and existing descending proof lookup. Preserve the historical document and artifacts.
- [x] Document cumulative historical proofs, an optional later witness fetch, and how historical TTL relates to the selected version. Record both review rounds in the new commit body without rewriting the published stack.
- [x] Run independent defensive review, the full Release gate, and pinned DIF replay on #161 revision `7aea589`.
- [x] Publish #161 at `7aea589` and update the PR review notes.
- [x] Confirm CI on the round-two head. [Passing CI run](https://github.com/moisesja/net-did/actions/runs/47378318627)
- [x] Sync #162 with the revised base and push `ff7c0a7` after 80 focused tests and an unchanged pinned ordinal replay.
- [x] Sync and push #163 at `5340db3` after the full stack passes the Release gate.
- [x] Obtain external review on `7aea589`. The reviewer accepted the selected-version fix and found a separate metadata inconsistency. [Round-three review](https://github.com/moisesja/net-did/pull/161#pullrequestreview-6194946950)

The three new positive assertions failed on `c0623a1` and passed on the revision. The Release build passed with zero warnings and errors. All 2,487 enabled tests passed, including 686 did:webvh tests and 233 W3C cases. Seven opt-in EVM tests skipped. The five offline samples and pinned DIF replay passed, with the same vector totals as round one.

Integrated revision `5340db3` passed 2,512 enabled tests (Core 795, Key 72, Peer 135, W3C 233, WebVh 708, Dependency Injection 28, Ethr 530, and Ethr Integration 11). Seven opt-in EVM cases skipped. The build reported zero warnings and errors. All five offline samples and diff checks passed. The #160 patch is identical to the previous stack. GitHub verified all three published heads are mergeable at their respective bases. [#161](https://github.com/moisesja/net-did/pull/161), [#162](https://github.com/moisesja/net-did/pull/162), [#163](https://github.com/moisesja/net-did/pull/163)

### Issue #158 external review round 3

Medium severity. The metadata walk in `WitnessValidator.cs:225–276` can miss staggered approvals when a later entry carries the proof needed to complete a preceding entry's threshold. Historical reads can disagree about the last valid metadata. The maintainer directed implementation of the linked review's fix, which uses a fixed controller-validated evidence range and permits a binary search. [Review](https://github.com/moisesja/net-did/pull/161#pullrequestreview-6194946950), [did:webvh v1.0 witness verification](https://identity.foundation/didwebvh/v1.0/#verifying-witness-proofs-during-resolution)

- [x] Confirm the review finding and scope the correction to historical metadata and bounded DID diagnostics.
- [x] Reproduce inconsistent metadata using staggered 2-of-2 and 2-of-3 approvals and an unwitnessed head. Verify the selected artifact scope and the expected error when selecting an unwitnessed version.
- [x] Apply cumulative evidence to metadata with one fixed proof horizon, session, and budget. Use a bounded search for the last witnessed prefix, keep the no-file fallback, and remove the superseded metadata walker.
- [x] Restore bounded DID context in witness and tail diagnostics. Clarify the proof budget behavior, changelog, and README.
- [x] Independently review and verify #161 revision `deb48d1` with the Release gate and pinned DIF replay.
- [x] Publish #161 at `deb48d1` and update its review notes.
- [x] Confirm GitHub CI on `deb48d1`. [Passing CI run](https://github.com/moisesja/net-did/actions/runs/47410758675)
- [x] Sync #162 to the revised base and push `665d1b4` after 82 focused tests and an unchanged pinned ordinal replay.
- [x] Sync and publish #163 at `d246054` after the full stack passes the Release gate.
- [x] Confirm the maintainer merged #161 at `4fb50d1` on December 4, 2026, closing #158.

Both staggered-proof regressions failed on `7aea589` and passed on the revision. The Release build passed with zero warnings and errors. All 2,489 enabled tests passed, including 688 did:webvh and 233 W3C cases. Seven opt-in EVM cases skipped. All five offline samples passed, and the pinned DIF replay totals stayed the same.

Integrated revision `d246054` passed 2,514 enabled tests (Core 795, Key 72, Peer 135, W3C 233, WebVh 710, Dependency Injection 28, Ethr 530, and Ethr Integration 11). Seven opt-in EVM cases skipped. The build reported zero warnings and errors. All five offline samples and diff checks passed. The #160 patch is identical to the previous stack. GitHub verified all three published heads are mergeable at their respective bases. [#161](https://github.com/moisesja/net-did/pull/161), [#162](https://github.com/moisesja/net-did/pull/162), [#163](https://github.com/moisesja/net-did/pull/163)

### After the #161 merge

The maintainer merged #161 at `4fb50d1`. GitHub closed #158 and retargeted #162 to `main`. #163 continues to target the branch for #162. [Merged #161](https://github.com/moisesja/net-did/pull/161), [Closed #158](https://github.com/moisesja/net-did/issues/158)

#162 was synced and pushed at `8d76fa4`. Its tree is identical to the previously verified `665d1b4` tree, and its diff against `main` matches the previously verified #159 patch. GitHub confirms its milestone and #159 closing reference. CI passed on the exact head, and external review is pending. [Passing main-base CI](https://github.com/moisesja/net-did/actions/runs/47411451793)

### Issue #159 external review round 1

Medium severity. `DidResolutionOptions.GetCacheDiscriminator` can map a supplied empty selector to the latest-version cache key or conflate values containing separators. `DefaultDidUrlDereferencer` detects ambiguous inputs only when `versionNumber` is present. Core forwards the typed option to methods that ignore it. A caller can receive a different DID document from the one requested. did:webvh v1.0 recommends matching an ordinal by integer value. NetDid defines its `invalidOptions` policy. [External review](https://github.com/moisesja/net-did/pull/162#issuecomment-7422415451), [did:webvh v1.0 Read (Resolve)](https://identity.foundation/didwebvh/v1.0/#read-resolve), [DID Resolution duplicate parameters](https://www.w3.org/TR/did-resolution/#duplicate-parameter-handling)

- [x] Confirm the findings on `8d76fa4` and assess the proposed scope.
- [x] Approve extending selector validation to legacy selectors and unsupported methods for 4.1.0. The maintainer approved the plan on December 4, 2026.
- [x] Reproduce 11 expected failures on `8d76fa4`, including ambiguous query options, cold and warm cache disagreement, and unsupported Ethereum ordinal selection.
- [x] Give cache option values distinct encodings for absent, empty, and separator-containing strings. Prove cold and warm queries select the same version.
- [x] Reject mixed or repeated recognized version selectors uniformly in DID URLs. Reject mixed direct version options in did:webvh. Keep a single empty legacy selector under its method's existing validation. Accept leading zeros for an ordinal's numeric value, including zero-padded forms, and test the upper bound and overflow. Preserve other query parameters and the signed log format.
- [x] Make built-in methods reject unsupported ordinal selection. Expose capability through existing method dispatch and a default opt-in point for custom resolvers. Validate DID syntax before asking a cached custom resolver about support.
- [x] Keep pure query-parser regressions in Core. Cover ordinal dereferencing with services, fragments, and `/whois` or bare paths. Exercise deactivated and witnessed histories and prove unsupported Ethereum selection makes no RPC call.
- [x] Update and verify the dual-selector DIF harness on the completed source. All 12 historical targets agree on the error, result envelope, and raw log. The pinned report retains 73 accepted happy paths out of 88, 21 rejected negative cases, and 11 matching negative error codes.
- [x] Complete independent defensive review and update the README, PRD, changelog, and verification ledger. The final code passed 2,540 enabled Release tests, including 233 W3C cases, and five offline samples. Seven opt-in EVM cases skipped. The build had zero warnings or errors.
- [x] Push #162 revision `2f80391`, confirm the PR targets `main`, and verify its closing reference for #159 in milestone 4.1.0.
- [x] Confirm the refreshed PR description and passing GitHub CI on `2f80391`. [Passing CI run](https://github.com/moisesja/net-did/actions/runs/47429614267)
- [x] Sync and push #163 at `0c84a99` on the revised base. Its deadline patch is unchanged. All 2,541 enabled Release tests and five offline samples passed with zero build warnings and errors. Seven opt-in EVM cases skipped. GitHub reports the stacked PR is mergeable.
- [x] Obtain external re-review on `2f80391`. The reviewer confirmed the round-one findings and requested two follow-ups. [Round-two review](https://github.com/moisesja/net-did/pull/162#issuecomment-7425000238)

### Issue #159 external review round 2

The maintainer directed the linked fixes. The PRD's API listings need the ordinal capability and current caching behavior. `DefaultDidUrlDereferencer` also still accepts repeated `service`, `serviceType`, and `relativeRef` parameters. W3C identifies duplicate standard scalar parameters as ambiguous and leaves error handling to implementations. NetDid will use its existing `invalidOptions` policy for duplicates of all six recognized single-valued parameters. [Round-two review](https://github.com/moisesja/net-did/pull/162#issuecomment-7425000238), [W3C DID Resolution §3.2.2](https://www.w3.org/TR/2026/CRD-did-resolution-1.0-20261130/#duplicate-parameter-handling)

- [x] Verify the missing PRD signatures, stale cache sample, and duplicate-detection boundary at `2f80391`.
- [x] Reproduce seven failures for decoded duplicates of the additional recognized query parameters on `2f80391`. An unknown duplicate alongside a valid version and service succeeds on the baseline.
- [x] Reject the duplicate cases before resolution and pass valid version-plus-service cases.
- [x] Update the interface and cache listings, spell out wrapper opt-in and the deliberate error choice, and label the changelog behavior change.
- [x] Complete independent defensive review and the Release gate and replay the pinned DIF vectors. Revision `c3aa499` passed 2,548 enabled Release tests, including 233 W3C cases. Seven opt-in EVM cases skipped. All five offline samples passed, the build had zero warnings or errors, and the 12-case dual-selector DIF report was byte-identical.
- [x] Push #162 at `c3aa499`, refresh its title and verification notes, and confirm the `main` base and #159 closing reference.
- [x] Confirm CI passed on exact revision `c3aa499`. [Passing GitHub CI](https://github.com/moisesja/net-did/actions/runs/47433694740)
- [x] Sync and push #163 at `b5fe417` on the revised base. Its deadline patch is unchanged. The full stack passed 2,549 enabled Release tests and all five offline samples with zero build warnings or errors. Seven opt-in EVM cases skipped. GitHub reports #163 is mergeable at its stacked base.
- [x] Confirm the maintainer merged #162 at `4c8f07e` on December 4, 2026, closing #159.

### Issue #160 external review round 1

High impact for writes. `UpdateCoreAsync` and `DeactivateCoreAsync` use timer cancellation, while `ExecuteOperationsAsync` and `TransactionPipeline` can proceed from completed tasks before a delayed callback fires. This can start signing, broadcasting, or follow-on RPC after the elapsed write budget. Existing write timeout filters check the timer token, so the elapsed timeout must also be classified explicitly. The read fix was accepted, and the reviewer requested deterministic coverage for additional RPC paths. [External review](https://github.com/moisesja/net-did/pull/163#pullrequestreview-6197679086)

- [x] Confirm #162 merged, #159 closed, and GitHub retargeted #163 to `main`. Push the ancestry-only sync at `e973a55` and confirm it passed GitHub CI. [Passing main-base CI](https://github.com/moisesja/net-did/actions/runs/47441322403)
- [x] Start the local Docker engine and confirm the unchanged #163 baseline passes the opt-in Anvil suite, 18 of 18 with zero skips.
- [x] Approve extending #160 from resolution to the Update and Deactivate write deadline for 4.1.0. The maintainer approved implementation in #163. [Scope decision](https://github.com/moisesja/net-did/pull/163#issuecomment-7426771781)
- [x] Reproduce delayed timer delivery with deterministic time for direct and relayed writes. The token-only baseline failed 16 cases and passed the three controls for a known revert, caller cancellation, and the nested read's own timeout.
- [x] Use one monotonic write budget across pre-flight, signing, broadcast, confirmation, and post-write reads. Keep timer cancellation for pending work. Classify elapsed write timeouts without timer delivery. Preserve confirmed and possibly-broadcast hash evidence, including a matching receipt already returned by RPC. Registry deployment retains its caller-token behavior.
- [x] Add read-path coverage for chain-id detection, finality and cache, version-time iteration, post-log processing, and `updated` / `nextUpdate` lookups. Restore the #116 regression rationale and verify timer setup. A controlled token-only mutation failed all 12 elapsed cases, including seven new cases. The unchanged guards passed all 38 focused tests.
- [x] Prove the pre-factory guard is reachable by consuming the budget during timer setup with no callback. Individual guard removals failed the intended late-log, finality, version-time, timestamp metadata, and pre-factory tests. Document the deadline clock. The resolver-only `a67ee59` passed 2,557 enabled tests, including 539 did:ethr and 233 W3C cases, and all five offline samples with zero build warnings or errors. Seven opt-in EVM cases skipped in the default suite.
- [x] Publish the resolver-only revision at `a67ee59` and refresh the PR verification notes.
- [x] Confirm GitHub CI passed on `a67ee59`. [Passing CI run](https://github.com/moisesja/net-did/actions/runs/47442401936)
- [x] Confirm the re-review verified the first read-path changes, entry guard, and GitHub CI. [Round-two review](https://github.com/moisesja/net-did/pull/163#pullrequestreview-6198115894)
- [x] Add the two remaining read-path regressions in `056dde5`. Individual token-only mutations caused an extra non-terminal log fetch and an unexpected `changed()` RPC. The restored guards passed the complete did:ethr unit project, 541 of 541.
- [x] Complete independent defensive review, the Release gate, and opt-in local Anvil verification. The Release build had zero warnings or errors. All 2,579 enabled tests passed, including 561 did:ethr and 233 W3C cases. Seven opt-in EVM cases skipped in the default suite, and the separate Anvil run passed all 18 cases. All five offline samples passed.
- [x] Push the write revision at `f466a66` and refresh the #163 title and verification for the combined resolution and write scope.
- [x] Confirm GitHub CI passed on `f466a66`. The PR is mergeable and awaits external re-review. [Passing CI run](https://github.com/moisesja/net-did/actions/runs/47449214428)
- [x] Obtain re-review on `f466a66`. The reviewer confirmed the write deadline fix and identified DID validation and cancellation follow-ups. [Third review](https://github.com/moisesja/net-did/pull/163#pullrequestreview-6198553817)

### Issue #160 external review round 3

The maintainer explicitly included the pre-existing identifier defect. Update and Deactivate accept some case-insensitive did:ethr prefixes that public resolution rejects. The RPC calls and transaction can already have happened when read-back detects the mismatch. A dependency's cancellation after the elapsed write deadline can also be classified differently depending on timer delivery. [Third review](https://github.com/moisesja/net-did/pull/163#pullrequestreview-6198553817)

- [x] Reproduce finding #1 in eight Update and Deactivate cases on `f466a66`. All eight mined an emulated transaction before read-back rejected the DID. Both checksummed-address controls passed. [DID Core syntax](https://www.w3.org/TR/did-1.0/#did-syntax)
- [x] Reject invalid DIDs at both write entry points using the resolver's rules, before obtaining an RPC client or signing. Preserve valid checksummed addresses.
- [x] Pin elapsed expiry during write timer setup. Removing only the entry guard fails both the Update and Deactivate factory assertions. Remove the duplicate read-back rethrow filter while retaining the inherited write budget and confirmed or in-flight evidence.
- [x] Classify dependency cancellation consistently once the monotonic write budget has elapsed. The prior implementation failed the delayed-callback case and passed the six controls. Preserve caller cancellation priority and independent dependency cancellation before expiry.
- [x] Make the optional deadline and explicit cancellation token mutually exclusive at transaction submission, and restore the observed-await regression rationale.
- [x] Complete independent defensive review and the Release suite. The build had zero warnings or errors, and all 2,597 enabled tests passed, including 579 did:ethr and 233 W3C cases. Seven opt-in EVM tests skipped in the default run.
- [x] Pass the five offline samples and all 18 tests in the separate local Anvil run. Update the PR verification and push `1a4982e`.
- [x] Confirm CI passed on `1a4982e`. GitHub reports #163 is mergeable. [Passing CI run](https://github.com/moisesja/net-did/actions/runs/47456822516)
- [x] Confirm the maintainer merged #163 at `239587c` on December 4, 2026, closing #160. [Merged PR](https://github.com/moisesja/net-did/pull/163)

### Release candidate verification

The release branch starts at `b75eb35`, which includes the merged #163 commit. The last published tag is `v4.0.0`, and `NetDidVersion` was 4.0.0 before the version stamp. The maintainer chose 4.1.0 for the added public metadata and version-selection APIs. The changelog records stricter handling of malformed identifiers and ambiguous queries.

The Release build had zero warnings or errors. All five offline samples exited successfully. The default suite passed 2,597 tests. The separate opt-in Anvil run passed all 18 integration tests with zero skips. The pinned DIF report was byte-identical, including agreement for all 12 historical targets by ordinal and full version ID. The regenerated W3C report changed only its timestamp.

| Suite | Passed | Skipped |
| --- | ---: | ---: |
| Core | 826 | 0 |
| Key | 72 | 0 |
| Peer | 135 | 0 |
| WebVh | 713 | 0 |
| Ethr | 579 | 0 |
| Dependency injection | 28 | 0 |
| W3C conformance | 233 | 0 |
| Ethr integration gate | 11 | 7 |

Inspected all six package and symbol archives. Every manifest declares its expected package ID and version 4.1.0. Intra-release dependencies also reference 4.1.0. The release PR and tag use the [release workflow](../.claude/skills/net-did-release/SKILL.md).
