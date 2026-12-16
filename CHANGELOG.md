# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- **`Microsoft.Bcl.Cryptography` no longer resolves to 10.0.2.** NetDid 4.1.0 pulled it in at 10.0.2
  through `Microsoft.IdentityModel.Tokens` 8.23.0. NuGet flags that version with a high-severity
  advisory ([GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg); restore warning
  NU1903). NetCrypto 2.0.0 depends on 10.0.16 directly, so NetDid's packages now resolve 10.0.16.
- **A `publicKeyJwk` could name different keys for NetDid and for other consumers.**
  Microsoft.IdentityModel's `JsonWebKey` reads JWK member names case-insensitively, and the last one
  wins. RFC 7517 compares names exactly and says unrecognized members "MUST be ignored", so a conforming
  consumer reads `"x"` and ignores `"X"`.
  - A JWK with both `"x"` (key A) and `"X"` (key B) therefore resolved to key B in NetDid, so a
    signature by B verified for that verification method, while case-sensitive consumers read key A.
  - With `"crv":"X25519","Crv":"Ed25519"`, NetDid saw a signing key where others saw a key-agreement
    key. A DID controller could show different keys to different verifiers.
  - IdentityModel also recognizes some names by `ToUpperInvariant` without consuming their value:
    `keys`, a wrong-case `priv` or `pub`, and names that upper-case onto a parameter, such as
    `"u\u017Fe"` (the long `ſ` upper-cases to `S`). It then reads that member's nested object as top-level members, so
    `{"x":A,"keys":{"x":B}}` resolved to key B, and `"keys":{"crv":"X25519"}` changed the key type.
  - `DidDocumentSerializer.Deserialize` (and so did:peer:4 resolution and did:webvh state) now
    refuses, as `JsonException`:
    - a `publicKeyJwk` whose member names are equal ignoring case;
    - one with a name IdentityModel recognizes but does not consume exactly (a lone `"X"` or `"KTY"`,
      or `keys`);
    - one with `priv` or `pub`. IdentityModel reads these AKP members (post-quantum keys such as
      ML-DSA, which NetDid does not support) into properties NetDid neither checks nor writes, so
      4.1.0 accepted such a JWK and dropped its key when the document was written again;
    - one in which any parameter IdentityModel models does not read exactly as written, including a
      JSON `null` for a parameter such as `kid`, `use`, `alg`, `x5c` or `oth`, which RFC 7517 types as
      a string or array. This check holds whatever IdentityModel's reader does with names or
      nesting.
  - RFC 7517 does not require this; it is local hardening against the case-insensitive reader.
  - A did:peer:4 document with such a JWK fails closed as `notFound`, the existing contract for an
    undecodable did:peer:4 document.
  - Pinned by `JwkMemberNameCaseTests` (Core and did:peer).
- **One bad key attribute could make a did:ethr DID unresolvable.** A `did/pub/Secp256k1/.../hex`
  attribute holding an uncompressed value that is not a point on the curve made `JwkConverter` throw
  `CryptographicException`, which the per-attribute skip did not catch. The whole DID then resolved as
  `internalError` instead of dropping that one verification method.
  - Only the identity owner can write the attribute, but it outlives an ownership transfer for its
    validity period.
  - The entry is now skipped like any other undecodable key, and keys published next to it still
    appear.
  - Ed25519, X25519 and Multikey attribute values are now checked before they are base58-encoded:
    the key length, the point for P-256, P-384, P-521 and secp256k1 (BLS12-381 is length-checked
    only, as its point check needs the native blst library), and a known codec for Multikey. The
    encoder is
    quadratic in its input: a 64 KiB value took about 8 s per resolution, and a larger one could
    exhaust the resolution deadline (`internalError`). A wrong-length key, which was published as a
    verification method no verifier could use, is now dropped, and so is a Multikey whose codec
    NetDid does not know. ethr-did-resolver keeps such keys, so a `#delegate-N` it lists can be
    absent in NetDid; the numbering of the others still matches, as the counter is consumed first.
  - A `did/pub/` name must now match ethr-did-resolver's grammar
    (`^did\/(pub|svc)\/(\w+)(\/(\w+))?(\/(\w+))?$`, ASCII `\w`) to become a key. NetDid split the name
    on `/` and built a key for any `did/pub/` name, such as `did/pub/Ed25519/sigAuth/x/y`, which the
    reference resolver counts but ignores, so a controller could show a signing key to NetDid
    verifiers that reference verifiers did not see. Such a name still consumes its `#delegate-N`
    number, as in the reference.
  - `UpdateAsync` with `AddAttributes` now refuses, with `ArgumentException` before any RPC, a
    `did/pub/` attribute the resolver would not publish as a key: a name outside the grammar above,
    or a value that is not a usable key of the named algorithm. One function decides both, so a
    successful Update never pays gas for a key that its name or value keeps out of the resolved
    document (PR #167 review).
    `did/svc/` attributes already had this rule (issue #145). `RemoveAttributes` stays unrestricted,
    so such an attribute published by another tool can still be revoked.
  - `UpdateAsync` also refuses, before any RPC, additions (attributes, services or delegates) in the
    same Update that sets `NewOwnerAddress` to the zero address, in any spelling the transaction
    builder accepts (with or without `0x`): that deactivates the DID, which then
    resolves with no keys or services, so the additions would never appear. It also refuses a
    `Validity` under one second, which the registry, counting whole seconds, recorded as already
    expired. Both cases used to be mined and paid for.
  - Additions to a DID that is already deactivated are still sent: ERC-1056 lets the identity's own
    key write to it, and they appear again only if the DID is reactivated by a later owner change.
    The resolved document of a deactivated DID shows none of them.
  - A key attribute the builder drops no longer adds its suite's `@context` entry (for example
    `ed25519-2020/v1` for a 31-byte Ed25519 value): `@context` now follows the verification methods
    actually published.
  - Pinned by `BrickProbeTests.Secp256k1Attribute_OffTheCurve_IsSkippedNotBricking`,
    `OkpOrMultikeyAttribute_NotAValidKey_IsDroppedWithoutEncoding`,
    `MultikeyAttribute_UnknownCodec_IsDropped_KnownCodecIsKept`, the `PubAttribute_Name…` tests,
    `Update_PubAttributeTheResolverWouldNotPublish_ThrowsBeforeAnyRpc` and
    `Update_RemoveAttributes_RevokesAnOutOfGrammarAttribute`.
- **A JSON `null` could be added to a did:webvh proof without the key.** DataProofsDotnet verifies a
  re-serialization of its proof model, which drops a `null` member (moisesja/dataproofs-dotnet#100).
  - So `"@context": null`, `"expires": null`, `"domain": null`, `"challenge": null`,
    `"nonce": null` or `"previousProof": null` could be inserted into a signed controller or witness
    proof, and NetDid still resolved the log.
  - A conforming `eddsa-jcs-2022` verifier hashes the proof as received and rejects it.
  - Update republished the edited proof verbatim. So anyone able to alter a served `did.jsonl` could
    make the next NetDid-authored log unresolvable by conforming resolvers.
  - NetDid now refuses a `null` in any of the 12 members the pipeline models: `id`, `cryptosuite`,
    `created`, `expires`, `verificationMethod`, `proofPurpose`, `challenge`, `domain`, `nonce`,
    `previousProof`, `@context` and `proofValue`. Data Integrity gives each a non-null type.
  - A controller proof with one is `invalidDidLog` on resolution and `FormatException` for Update and
    Deactivate (the existing malformed-proof contract). A witness proof with one makes
    `did-witness.json` fail to parse, as other malformed witness proofs already do, even beside a
    valid approval: a version that needs witnessing resolves `witnessValidationFailed`, and a
    historical resolution's later metadata stops before the first witnessed entry.
  - Extension members keep their `null` values, which the signature already covers.
  - Pinned by `NullProofMemberTests`.
- **One key had several DID strings in did:key and did:peer.** Resolution decoded any multibase base,
  so the same key encoded in base64url (`u`), base32 (`b`, `B`) or base36 (`k`, `K`) resolved as a
  different DID string. Code that compares DID strings (deny lists, caches, audit trails) could be
  bypassed with such an alias.
  - did:key v0.9 requires `invalidDid` for a header other than the one listed for the key type,
    "so that each public key has exactly one did:key value". Every key type NetDid supports is
    listed with `z`.
  - The peer DID ABNF fixes `transform = "z"`.
  - Controlled Identifiers v1.0 §2.2.2 requires `z` for every Multikey type NetDid supports.
  - did:key, did:peer:0 and did:peer:2 keys, and the did:peer:4 long form, must now be base58-btc
    (`z`); another base is `invalidDid`. did:peer:2 Create refuses a signer key in another base.
  - `DefaultVerificationMethodResolver` refuses a non-`z` `publicKeyMultibase` with
    `FormatException`, its contract for a malformed Multikey.
  - A did:peer:2 service block must be canonical base64url without padding. `Convert` ignored the
    unused low bits of the last character, so flipping one gave a second DID for the same document.
  - A did:peer:2 identifier must follow its ABNF (`"did:peer:2" 1*element`, `element = "." …`): the
    separator after `2` is `.`, and no element is empty. Resolution ignored that character and skipped
    empty elements, so `did:peer:2..V…`, `did:peer:2xV…` and a trailing `.` were aliases. Element
    order is not checked, because the ABNF allows any order.
  - did:peer:2 still has spec-allowed variants at the JSON level (abbreviated or full service names,
    member order, whitespace), so it is not one DID string per document.
  - Pinned by `MultibaseHeaderTests` (did:key and did:peer), `CanonicalServiceBlockTests`,
    `Numalgo2GrammarTests` and `MultikeyInAnotherBase_ThrowsFormatException`.

### Changed

- **Dependency upgrades: NetCrypto 2.0.0, DataProofsDotnet.Core 2.1.0, NetCid 1.7.0** (issue #165). These raise
  the minimum versions NetDid's packages declare. NetDid's own public API is unchanged, but it
  exposes NetCrypto types (`ISigner`, `IRecoverableDigestSigner`, `KeyType`, `KeyPair`), and
  NetCrypto 2.0.0 is a major release that removes public types. **This is breaking for some
  consumers, so the next NetDid release should be a major version (5.0.0).**
  - **`NetCrypto` 1.9.1 → 2.0.0**
    ([release notes](https://github.com/OpaqAI/crypto-dotnet/blob/v2.0.0/CHANGELOG.md)).
    - **The alias-only key-store layer is removed:** `IKeyStore`, `InMemoryKeyStore` and
      `KeyStoreSigner`. NetDid never used it, but its README, PRD and SECURITY.md documented it. Code
      that used it moves to `ICapableKeyStore` (`CapableInMemoryKeyStore` for tests); NetCrypto's
      release notes map every removed member to its replacement. `CapableInMemoryKeyStore`'s
      `CreateSignerAsync(alias, instanceId, algorithm)` returns a `KeyInstanceSigner` bound to one key
      instance. After an alias is deleted and re-created, a signer for the old instance throws
      `KeyNotFoundException` instead of signing with the new key. did:webvh Update propagates that
      exception. did:ethr reports it as `EthereumInteractionException` with the store's exception as
      `InnerException`, and broadcasts nothing. `CreateSignerAsync` is typed `ISigner`; a secp256k1
      `KeyInstanceSigner` (`KeyStoreAlgorithms.Es256K`) also implements `IRecoverableDigestSigner`, so
      cast it for did:ethr. New `KeyStoreSignerTests` (did:webvh and did:ethr) and
      `ReadmeKeyStoreExampleTests` pin this. The 15 `InMemoryKeyStoreTests`, which tested NetCrypto's
      removed type rather than NetDid, are removed.
    - **Update NetCrypto's dependents together.** A package compiled against NetCrypto 1.x that
      uses a removed type fails at run time (`TypeLoadException` or `MissingMethodException`) once
      NetDid raises NetCrypto to 2.0.0. **`DidComm.Adapters.NetDid` 1.5.1 and earlier are affected:**
      `NetDidKeyStoreSecretsResolver` and `KeyStoreEcdhKey` take `NetCrypto.IKeyStore` and fail to
      load. An application that uses them should stay on NetDid 4.x until a DidComm adapter built on
      `ICapableKeyStore` is released. `DidComm.Core` 1.5.1, `ZcapLd.Core` 6.0.1 and
      `ZcapLd.AspNetCore` 6.0.1 load against NetCrypto 2.0.0. So does DataProofsDotnet.Core 2.1.0,
      although it was compiled against NetCrypto 1.7.1: a metadata scan of its IL found every NetCrypto
      type and member it references in 2.0.0, with the same signature.
    - **Resolution: EC JWK coordinates must be full width.**
      `DefaultVerificationMethodResolver.ResolveKeyAsync` now refuses an EC JWK whose `x` or `y` is not
      exactly the curve's coordinate width (RFC 7518 §6.2.1.2–3), as `ArgumentException`, the 4.1.0
      (#152) contract for a malformed JWK. 4.1.0 accepted an `x` with its leading zero byte trimmed, or a
      `y` with an extra leading zero byte, when the point was on the curve, and raised
      `CryptographicException` for an empty coordinate. An encoder that drops leading zero bytes
      produces such JWKs for about 1 key in 128 on P-256, P-384 and secp256k1, and about 3 keys in 4 on
      P-521. Re-encode them with full-width coordinates, which `JwkConverter.ToPublicJwk` writes. Pinned
      by `NetCrypto2_EcJwkCoordinateNotFullWidth_ThrowsArgumentException`, whose refused cases fail
      against 1.9.1. A wrong-length Ed25519 or X25519 JWK still raises `ArgumentException`, but the
      message is now NetCrypto's ("The X25519 public key cannot be 64 bytes."), because NetCrypto
      rejects the key before the resolver's own check runs.
    - **Signing.** `IRecoverableDigestSigner.SignDigestAsync` no longer promises RFC 6979
      determinism; NetCrypto's own signers stay deterministic. did:ethr does not depend on it: it signs
      each transaction once and checks that the signature recovers to the sender. It normalizes the
      transaction signature to low-S (EIP-2); the inner ERC-1056 meta-transaction signature goes to the
      registry's `ecrecover` as the signer returned it, as before. `KeyPairSigner.SignDigestAsync` now
      checks that its signature recovers to its public key. A `KeyPairSigner` whose key pair's public
      half belongs to another key therefore fails inside NetCrypto: did:ethr reports
      `EthereumInteractionException` with a `CryptographicException` as `InnerException`, instead of its
      own recovery-mismatch message. Nothing is broadcast either way.
    - **If you use the `ICryptoProvider` that `AddNetDid()` registers** (through `AddNetCrypto()`),
      `Verify` now returns `false` for a secp256k1 key in SEC1 hybrid encoding (`0x06`/`0x07`). It
      also accepts only strict DER for P-256, P-384 and P-521 DER signatures. NetDid itself verifies
      neither.
    - **`AddNetDid()` registers more NetCrypto services.** Through `AddNetCrypto()` it now also
      registers `IBbsHolderBindingProvider`, `IBbsPseudonymCustody` and `IBbsHolderBindingCustody`. The
      two custody services resolve only once the application registers an `IBbsHolderStateStore`.
      They are factories, so `ValidateOnBuild` still passes.
  - **`DataProofsDotnet.Core` 1.4.0 → 2.1.0**
    ([release notes](https://github.com/moisesja/dataproofs-dotnet/blob/v2.1.0/CHANGELOG.md)).
    2.0.0's breaking changes and its security fix (GHSA-6fxh-mc39-94vc) are in the RDFC and
    bbs-2023 suites, which NetDid does not register. did:webvh uses only `eddsa-jcs-2022`, and its
    signed bytes do not change. 2.1.0's JCS suites refuse three inputs: a secured document whose
    `@context` is `null`; proof options that carry `@context` over a document without one; and
    options whose `@context` belongs to a disposed `JsonDocument`. NetDid signs log entries and
    witness proofs with none of them. A did:webvh log written by DataProofsDotnet 0.1.0-preview.1
    still verifies (`DataProofsUpgradeCompatibilityTests`), and the DIF did:webvh test vectors replay
    with the same results as on 4.1.0. **Update every DataProofsDotnet package together:** if you
    reference `DataProofsDotnet.Legacy`, `.Jose`, `.Rdfc`, `.Cose` or
    `.Extensions.DependencyInjection` directly, move it to 2.1.0 as well. Adopting the first
    DataProofsDotnet release built against NetCrypto 2.0 is tracked in issue #166.
  - **`NetCid` 1.6.0 → 1.7.0**
    ([release notes](https://github.com/OpaqAI/net-cid/blob/v1.7.0/CHANGELOG.md)). It adds API and
    fixes trimming and native AOT. `JcsCanonicalizer` now canonicalizes a `JsonValue` that wraps a
    CLR object using that value's own `JsonTypeInfo`. NetDid canonicalizes only parsed `JsonElement`
    values, so SCIDs and entry hashes are unchanged.
  - **Other packages.** `Microsoft.Extensions.*` 10.0.14 → 10.0.16. These stay on the 10.0 line,
    which matches NetDid's `net10.0` target and NetCrypto's own dependency. Also
    `Microsoft.IdentityModel.Tokens` 8.23.0 → 8.25.0 and `Microsoft.SourceLink.GitHub` 10.0.403 →
    10.0.405. Test only: `Microsoft.NET.Test.Sdk` 18.13.0, `Microsoft.CodeAnalysis.CSharp` 5.13.0,
    `xunit.v3.mtp-off` 4.0.4, `xunit.runner.visualstudio` 4.0.2, `coverlet.collector` 10.1.1 and
    `Testcontainers` 4.17.0.
- **did:webvh writes honour a cancelled token before signing.** Create, Update and Deactivate check
  the token immediately before calling the signer and throw `OperationCanceledException` if it is
  cancelled. Before, a Create with an already-cancelled token completed. With NetCrypto 2.0, whose
  `KeyPairSigner` checks the token, the outcome would otherwise have depended on the signer: a custom or
  remote `ISigner` that ignores the token now gets the same behaviour. Update and Deactivate already
  stopped for a token cancelled before log validation, and now also stop for one cancelled after it.
  The token is checked again at the moment the signer is called, so one cancelled during proof
  preparation (after the earlier check) never reaches a signer that ignores it, and once more after
  the signer returns, so a token cancelled while such a signer runs also returns no log. The write
  still waits for that signer to finish; it does not abandon it (PR #167 review). Pinned by `WriteCancellationTests`.

### Fixed

- **did:webvh no longer returns a log its own resolver rejects when the signer misbehaves.** The
  `ISigner` seam is caller-supplied, and a signer could get a successful write whose log resolved as
  `invalidDidLog`. Examples: a signer that signs with a different key than it advertises, such as a
  third-party key store or HSM adapter with the old alias-only semantics; a key that rotates while a
  signature is in flight; or an advertised key that is not an Ed25519 Multikey. Now:
  - Create, Update and Deactivate read the signer's `MultibasePublicKey` once per write and use that
    value for everything the entry says about the key.
  - Create, and Deactivate under pre-rotation, refuse an advertised key that is not an Ed25519 Multikey
    with `ArgumentException` before the signer runs, applying the rule the resolver applies to
    `updateKeys`.
  - The cryptosuite signs through an adapter that reports that one key value, so it never calls the
    signer's getters again.
  - Each proof is verified under the entry's key before the log is returned. A proof that does not
    verify, or a signature the cryptosuite cannot use, throws `CryptoVerificationException`. This
    covers a signature that is not 64 bytes, which used to escape as DataProofsDotnet's
    `ProofGenerationException`, and a signer that returns no signature or no task, which used to
    escape as `NullReferenceException`.
  did:ethr already makes the matching check by recovering the signature. Pinned by
  `SignerProofCheckTests`.
- **did:peer:2 Create accepts a valid uncompressed EC key.** A signer that advertises an
  uncompressed P-256, P-384, P-521 or secp256k1 point in base58btc, a form a third-party key store
  can keep, is now embedded as compressed SEC1, as did:peer:0 and did:key already do. Supply signer
  keys as base58btc (multibase prefix `z`): a key in any other multibase encoding is now refused (see
  Security, "One key had several DID strings"). Before, numalgo 2 embedded
  the key as given and its own resolution refused it with `ArgumentException`. The compressed and
  uncompressed forms of one key now give the same DID, and an invalid point is still refused. Pinned
  by `Numalgo2UncompressedKeyTests`.
- **Flaky did:ethr deadline tests.** Four tests set a short wall-clock `WriteDeadline` (25 ms to
  2 s) and asserted evidence that exists only if signing and pre-flight finished before it fired: an
  in-flight hash, or a confirmed receipt. Under full-suite load the deadline could fire before the
  broadcast. `Issue109_TokenIgnoringHangingReceipt_StillCannotOutliveWriteDeadline` failed once in 9
  full runs after the NetCrypto upgrade added a recovery check to signing, most likely this way; a
  300 ms delay injected before signing reproduces the failure. The tests now use a shared
  `DeferredClock` test helper. Each test waits until the write is parked at the checkpoint it names
  (a hung or pending receipt, or a hung read-back) and then delivers the deadline, so the deadline
  fires while that wait is pending. With the 300 ms delay injected, three of the old tests fail and
  none of the new ones do. Two mutations that make a wait ignore the deadline after dispatch are
  caught by the new tests. The tests are
  `Issue109_TokenIgnoringHangingReceipt_StillCannotOutliveWriteDeadline`,
  `Update_ReceiptNeverArrives_FailsOnTheWriteDeadline`,
  `Issue107_InternalDeadlineWhileReceiptPending_ReportsInFlightHash` and
  `Issue107_DeadlineIncludesNonCooperativePostWriteReadback`. Test-only change.

### Documentation

- README, PRD (§4, §11, §13.3 and Appendix A.3) and SECURITY.md now document NetCrypto 2.0's
  `ICapableKeyStore`, `CapableInMemoryKeyStore` and `KeyInstanceSigner` instead of the removed
  key-store layer. `ReadmeKeyStoreExampleTests` runs the README's "Key Store" example and fails if the
  README's code block stops matching it. PRD §11.2 no longer lists a `FileSystemKeyStore`, which was
  never implemented. Its source tree no longer lists crypto interfaces and an `Encoding/` folder that
  moved to NetCrypto and NetCid in 2.0.0. The README's per-project test counts are current again.
  Links to NetCrypto point to `github.com/OpaqAI/crypto-dotnet`.

## [4.1.0] - 2026-12-04

### Security

- Upgraded NetCrypto from 1.7.1 to 1.9.1. Applications that verify BBS proofs through the
  `IBbsCryptoProvider` registered by `AddNetDid()` pick up fixes for forged presentations,
  identity keys and proof points, incorrect disclosed-message index binding, and unbounded
  work in proof verification. The upgrade also isolates and wipes provider-facing private-key
  buffers and includes the 1.9.1 fix for the BBS signing stack-exhaustion regression in 1.9.0.
  [NetCrypto release notes](https://github.com/moisesja/crypto-dotnet/blob/v1.9.1/CHANGELOG.md)

- **Resolved public-key validation** (issue #152). `DefaultVerificationMethodResolver.ResolveKeyAsync`
  checks decoded Multikey and JWK lengths before returning key bytes and validates SEC1 and
  BLS12-381 public points in Multikeys. Ed25519 and X25519 validation is limited to length.
  Malformed Multikey encodings raise `FormatException`. An unsupported key type, malformed JWK,
  incorrect key length, or invalid BLS12-381 key raises `ArgumentException`. Invalid elliptic-curve
  points in EC JWKs or expected-length SEC1 Multikeys raise `CryptographicException`. BLS native
  initialization failures propagate as `TypeInitializationException`. Publish EC Multikeys
  using the compressed SEC1 encoding.

### Changed

- **DID key validation.** `did:key` and `did:peer:0` creation now throw `ArgumentException` for
  invalid public-key lengths or points across all supported key types. Valid uncompressed SEC1
  points are still normalized before encoding. Some BLS12-381 `did:key`, `did:peer:0`, and
  `did:peer:2` identifiers that resolved in NetDid 4.0.0 now return `invalidDid` because their
  embedded keys are non-canonical, the identity, or outside the prime-order subgroup.
  `did:peer:0` now reports malformed embedded keys as `invalidDid` instead of `notFound`.
- **BLS native dependency.** Validating BLS12-381 DID keys requires a loadable blst library.
  `Nethermind.Crypto.Bls` 1.0.5 ships native assets for `linux-x64`, `linux-arm64`, `osx-x64`,
  `osx-arm64`, and `win-x64`. A dependency load or initialization failure during did:key or did:peer resolution reports
  `internalError`.
- **NetCrypto callers.** BBS `VerifyProof` requires strictly ascending `revealedIndices`, rejects
  proofs with trailing bytes, and rejects proofs covering more than 4,096 messages by default.
  BLS `Verify` requires compressed public keys and signatures. Provider-backed signing with
  `KeyPairSigner` and provider-backed signing and key agreement with `InMemoryKeyStore` or
  `CapableInMemoryKeyStore` require raw private keys of 48 bytes for P-384, 66 bytes for P-521,
  and 32 bytes for the other supported types.

### Added

- **did:webvh document metadata** (issue #137). `DidDocumentMetadata.Scid` exposes the self-certifying
  identifier as `scid`. `DidDocumentMetadata.VersionNumber` exposes the selected entry's ordinal as
  numeric `versionNumber`, a DIF interoperability extension beyond did:webvh v1.0 metadata. The
  current DID Resolution draft permits numbers, while DID Core 1.0 §7.3 excluded them. Both properties
  are populated at creation and on resolution, including historical resolution.
- **Behavior change: effective did:webvh metadata** (issue #158). Resolution and full-document
  dereferencing now expose `watchers` and `witness` from the last valid log entry, including for
  historical queries. The selected version supplies `ttl`, `portable`, and the document. Verified
  later deactivation also appears in historical metadata. TTL and the witness threshold use
  decimal strings. The portability flag represents controller policy. Relocation remains unsupported.
- **did:webvh ordinal selection** (issue #159). Use `DidResolutionOptions.VersionNumber` or
  `?versionNumber=N` to resolve the authenticated log entry at a positive ordinal. An ordinal
  beyond the log returns `notFound`. Methods advertise support with
  `DidMethodCapabilities.VersionNumber`. Custom resolvers and decorators advertise or forward
  `IDidResolver.SupportsVersionNumber`. Unsupported ordinal requests return `invalidOptions`.
- **Behavior change: DID URL query validation and version caching** (issue #159). Dereferencing
  returns `invalidOptions` for repeated `service`, `serviceType`, `relativeRef`, `versionId`,
  `versionTime`, or `versionNumber`, and for mixed version selectors. Direct did:webvh resolution
  also rejects mixed selectors. The cache distinguishes omitted and empty values and keeps
  each version and representation separate.

### Fixed

- **did:ethr resolution and write deadlines** (issue #160). Check monotonic elapsed time
  even when timer delivery is delayed and dependency tasks complete synchronously. Resolution
  returns `internalError` on expiry. Update and Deactivate stop dispatching new transactions or
  read-back RPCs after the write deadline and preserve confirmed and in-flight transaction hashes.
  Cancellation from an RPC or signer await after budget expiry is reported as a write deadline
  failure.
- **did:ethr write identifier validation** (issue #160). Update and Deactivate apply the resolver's
  DID syntax before creating an RPC client or signing a transaction. Valid checksummed Ethereum
  addresses are accepted.
- **Behavior change: did:webvh cumulative witness proofs** (issue #158). Historical reads and
  current metadata can use proofs on later published, controller-validated entries of the same
  DID. This supports witness files that retain only the latest proof for each witness, even when
  the log head still lacks its threshold. Returned documents and included artifacts still end
  at the requested version.
- **Behavior change: did:webvh parameter validation** (issue #158). Resolve, Update, and Deactivate
  validate non-negative TTL and require `portable: true` to appear only at genesis. Update
  validates the same TTL constraint before signing. The supported log TTL range is 0 through
  2,147,483,647 seconds. Omission inherits the previous TTL or the method default. Explicit
  legacy `null` is rejected.
- **Behavior change: did:webvh genesis timestamp** (issue #138). Create and successful
  resolution of genesis return `updated` equal to `created`, following the
  [did:webvh v1.0 example](https://identity.foundation/didwebvh/v1.0/#read-resolve).
  [DID Core 1.0 §7.1.3](https://www.w3.org/TR/did-1.0/#did-document-metadata) and
  [DID Resolution §4.3](https://www.w3.org/TR/2026/CRD-did-resolution-1.0-20261130/#did-document-metadata)
  omit `updated` before any Update operation. Successful did:webvh resolution now always
  sets `Updated`, replacing the previous `Updated is null` signal for genesis. Use
  `VersionNumber == 1` to identify the selected did:webvh genesis version. A historical
  selection can return genesis even when later entries exist. Other DID methods keep their
  own metadata semantics. For example, did:ethr can still return null before a recorded change.
  Historical did:webvh resolution reports the selected version's timestamp. This is a
  deliberate departure from the literal did:webvh v1.0 last-valid-entry rule for a log with
  a later valid entry, consistent with four of five implementations that selected genesis
  in the [pinned DIF multi-update vector](https://github.com/decentralized-identity/didwebvh-test-suite/tree/f792ce4568c8c3efb3b6a055a1c2ba963dc00c35/vectors/multi-update).
- **Behavior change: did:webvh identifier validation** (issue #139). Resolution now validates
  the published SCID and the domain, port, and path before any fetch. Previously accepted malformed
  identifiers, including short SCIDs, IP literals, single-label hosts, or invalid ports, return
  `invalidDid`. Create and Update reject nonconforming locations before signing. To replace a
  previously published nonconforming DID, create a new DID at a fully qualified DNS name because
  the original location is bound into the signed log and SCID. Create emits `%3A` for a supplied
  port separator, and resolution accepts either case. Missing logs still return `notFound`. Richer
  resolution error metadata is tracked in #123.

## [4.0.0] - 2026-10-28

**Upgrading from 3.1.0.** The major version is for one wire-format break: witnessed did:webvh DIDs.
Public API changes are additive, apart from the `AbiDecoder` nullability change noted under
*Fixed*. Check these before upgrading:

- **Witnessed did:webvh DIDs** (issue #135). A `did-witness.json` written by NetDid 3.1.0 or
  earlier fails validation under the spec format. Collect new witness proofs for each affected DID.
  `Update` and `Deactivate` throw `ArgumentException` when `CurrentWitnessContent` uses the old
  format.
- **DataProofsDotnet** (issue #144). If your application references a DataProofsDotnet package
  directly, move it to 1.4.0 with this release. Mixing versions fails at run time with
  `MissingMethodException`.
- **Stricter input validation** (issues #131, #145). Documents, DID URLs, JWKs and did:peer:2
  inputs that break DID Core or method rules are now rejected. did:webvh logs dated more than
  5 minutes in the future resolve as `invalidDidLog`. Several malformed-input paths throw a
  different exception type than before. The entries below marked **Behavior change** list each
  one.

### Security

- **Vulnerable build- and test-time transitive packages removed** (issue #144). A fresh restore of
  3.1.0 resolved two packages with published advisories, and their NuGet audit warnings
  (NU1902/NU1903) broke the zero-warning Release build:
  - `Microsoft.SourceLink.GitHub` 10.0.300 → 10.0.403 brings `Microsoft.Build.Tasks.Git` 10.0.403
    ([GHSA-23fw-v26w-5fgq](https://github.com/advisories/GHSA-23fw-v26w-5fgq), moderate,
    information disclosure). It is build-time only (`PrivateAssets="All"`), but it runs whenever
    `publish.yml` packs a release.
  - `Testcontainers` 4.13.0 → 4.16.0 brings `SSH.NET` 2026.0.0
    ([GHSA-q939-rpr3-3284](https://github.com/advisories/GHSA-q939-rpr3-3284) and
    [GHSA-mggc-4xg6-vcxf](https://github.com/advisories/GHSA-mggc-4xg6-vcxf), both high). Only
    `NetDid.Method.Ethr.IntegrationTests` uses it; nothing ships to consumers.

  `dotnet list package --vulnerable --include-transitive` now reports nothing.

### Changed

- **Runtime dependency refresh** (issue #144). These raise the minimum versions NetDid's packages
  declare:
  - **`NetCrypto` 1.4.0 → 1.7.1.** Since 1.5.0, `DefaultCryptoProvider.Verify` accepts a high-S
    secp256k1 signature by normalizing it to low-S. NetDid never relies on `Verify` to reject one:
    did:ethr enforces EIP-2 low-S itself before a transaction is encoded, recovery goes through
    `Secp256k1Recoverable` (unchanged), and did:webvh verifies only `eddsa-jcs-2022`. The
    high-S rejection tests for the encoder and the chain emulator still pass. 1.6.0
    (`ICapableKeyStore`) and 1.7.x (`TransferableKeyMaterial`) are additive and unused here.

    **If you use the `ICryptoProvider` that `AddNetDid()` registers** (through `AddNetCrypto()`)
    to verify secp256k1 signatures yourself, for example ES256K, it now accepts both `(R, S)` and
    its high-S twin `(R, n−S)`. If your protocol requires low-S, check `S ≤ n/2` yourself. Key any
    replay or deduplication check on the signed message, never on the signature bytes.
  - **`DataProofsDotnet.Core` 1.1.1 → 1.4.0** (1.4.0 requires NetCrypto 1.7.1). 1.2.x and 1.3.0
    change nothing in `DataProofsDotnet.Core`. 1.4.0 checks the JSON it is given before reading
    it, and rejects a secured document that fails the check up front, as one document-level
    `PROOF_TRANSFORMATION_ERROR`. NetDid's own parse boundary already rejects duplicate members,
    invalid UTF-8, unpaired surrogates in the members it reads, and excess depth. The only input
    that now reaches the new check is an unpaired surrogate escape in a proof extension member
    NetDid does not read. Before 1.4.0 that proof failed individually; it still resolves
    `invalidDidLog` (pinned by `Issue144_ProofExtensionWithUnpairedSurrogate_ResolvesInvalidDidLog`).
    Only the reason text changes, in logs and in the `LogChainValidationException` message that
    Update and Deactivate throw for such a log. Create, Update, Deactivate and witness validation
    otherwise behave the same. The DIF did:webvh compliance-vector replay produces a
    byte-identical report, and the issue #110 pre-upgrade `did.jsonl` fixture still verifies.

    **Upgrade note: update every DataProofsDotnet package together.** 1.4.0 changes
    `DataIntegrityProof.Type` and `AdditionalProperties` from `init` to `set`. That is
    source-compatible but not binary-compatible. An assembly compiled against an earlier
    `DataProofsDotnet.Core` that sets either member fails at run time with `MissingMethodException`
    once NetDid raises Core to 1.4.0. This includes `DataProofsDotnet.Legacy` 1.3.0, whose
    LD-Signature suites set `Type`. If your application references `DataProofsDotnet.Legacy` or
    another DataProofsDotnet package directly, move it to 1.4.0 as well, and rebuild your own code
    that sets those members. NetDid itself sets neither member, and no NetDid public API exposes
    a DataProofsDotnet type.
  - `Microsoft.Extensions.Caching.Memory`, `.Logging.Abstractions`, `.DependencyInjection`,
    `.DependencyInjection.Abstractions` and `.Http` 10.0.8 → 10.0.14 (servicing releases);
    `Microsoft.IdentityModel.Tokens` 8.19.1 → 8.23.0.
- **Test stack moved off FluentAssertions and xUnit v2** (issue #144). No NetDid package ships any
  of these.
  - `FluentAssertions` 7.0.0 → **`AwesomeAssertions` 9.6.0**, the Apache-2.0 community fork
    (FluentAssertions 8 and later are commercially licensed). A source diff of every assertion the
    suite uses found one that got looser: since FluentAssertions 8, `OnlyContain` passes on an
    empty collection, so the issue #119 credential-leak check would have passed if nothing was
    logged. It now asserts the log is non-empty first, pinned by
    `Issue144_AssertNoSentinel_RejectsAnEmptyLog`.
  - `xunit` 2.9.3 (deprecated) → **xUnit v3** via `xunit.v3.mtp-off` 4.0.2 and
    `xunit.runner.visualstudio` 4.0.1. The `mtp-off` package keeps tests on VSTest under the
    .NET 10 SDK, so `dotnet test`, its `--filter` syntax and `coverlet.collector` work as before.
    Test projects now build as executables. The v3 analyzer rule xUnit1051 is suppressed in test
    projects; CONTRIBUTING.md explains why.
  - `NSubstitute` 5.3.0 → 6.2.0, `Microsoft.NET.Test.Sdk` 18.6.0 → 18.11.0,
    `Microsoft.CodeAnalysis.CSharp` 5.6.0 → 5.9.0, `coverlet.collector` 10.0.1 → 10.1.0.
  - DataProofsDotnet 1.4.0 no longer lets a proof extension reuse the name of a modeled proof
    member. The issue #101 array-valued `domain` characterization therefore builds its proof with a
    hand-computed `eddsa-jcs-2022` signature, and `Issue144_HandSigner_MatchesStockSuiteByteForByte`
    proves that signer byte-identical to the stock suite. 1.4.0 still models `domain` as a single
    string, so an array-valued `domain` still resolves `invalidDidLog`.

  `dotnet list package --outdated` and `--deprecated` now report nothing.

### Fixed

- **Unpaired UTF-16 surrogates in parsed JSON now get the correct error** (issue #145).
  Resolution already failed closed for this input; only the reported error was wrong. NetDid
  rejects duplicate JSON members, which means `System.Text.Json` decodes every member name while
  parsing. A lone surrogate escape in a name (for example `"\uD800":1`) therefore throws
  `InvalidOperationException` from the parse itself, not `JsonException`, and two parse
  boundaries let it escape. The adversarial review found three more paths of the same kind; they
  are fixed here too.
  - **did:webvh:** a fetched `did.jsonl` line now resolves as `invalidDidLog` instead of
    `notFound` when it contains a lone surrogate in a member name at any depth, or in a value that
    the typed model never reads (for example an unknown member inside `publicKeyJwk`, which was
    decoded only later, while the entry was re-serialized for hashing). Every string in an entry
    is now decoded once at the parse boundary. `UpdateAsync` and `DeactivateAsync` throw their
    documented `FormatException` for such a `CurrentLogContent` instead of a raw
    `InvalidOperationException`.
    - Such a line is now a log-level parse failure, like any other unparseable line. A request
      for an earlier version of that log therefore also returns `invalidDidLog`. Before, it
      returned `notFound`, or, when the requested version was itself a deactivation, the
      deactivated result.
  - **Core:** `DidDocumentSerializer.Deserialize` now throws `JsonException`, as it does for every
    other malformed document, in three cases:
    - a lone surrogate escape in a member name (both overloads; was `InvalidOperationException`);
    - a raw lone surrogate char anywhere in the `string` overload's input (was
      `ArgumentException`);
    - ill-formed UTF-8 in the `ReadOnlySpan<byte>` overload. This used to be accepted silently
      inside an extension object. The duplicate check compared those names as raw bytes, so two
      ill-formed names that both decode to U+FFFD passed, and the document could not then be
      re-serialized and read back. The overload now requires strict UTF-8, as did:webvh already
      does for fetched logs.

    Messages are fixed text and never repeat the input. The original exception is kept as
    `InnerException`. A caller that caught `InvalidOperationException` or `ArgumentException`
    for this input must catch `JsonException`. `ArgumentNullException` for `null` is unchanged.
  - **did:webvh `DataIntegrityProofValue.Parse(string)`** now throws its documented
    `JsonException` for a raw lone surrogate char instead of `ArgumentException`.
  - Unchanged: the did:webvh witness-file parser already mapped a lone-surrogate name to an
    unparseable file (`witnessValidationFailed` on resolve, `ArgumentException` for
    `CurrentWitnessContent`). New tests now pin that behavior. did:peer and did:ethr resolution
    already mapped it.

  The adversarial review also found three older defects of the same kind. They are fixed here too:
  - **did:ethr `DefaultEthereumRpcClient`:** a node response whose result object had a duplicate
    member, or an unpaired surrogate in a member name or string value, leaked a raw
    `ArgumentException` or `InvalidOperationException` from `GetBlockTimestampAsync`,
    `GetTransactionReceiptAsync`, `GetFinalizedBlockNumberAsync`, and every method that reads a
    string result (`GetBlockNumberAsync`, `GetChainIdAsync`, `CallAsync`, and others). These now
    throw `EthereumInteractionException` with fixed text. One consequence for resolution:
    - Before, with the opt-in event-history cache enabled, such a finalized-block response failed
      resolution as `internalError`.
    - Now it makes `GetFinalizedBlockNumberAsync` return `null` as documented, and resolution
      falls back to the full uncached walk.
  - **did:webvh witness authoring:** a witness proof that cannot be canonicalized with JCS
    (RFC 8785) made Create, Update, and Deactivate throw `NetCid.JcsFormatException`. Examples are
    a proof holding an unpaired surrogate, a number such as `1e400`, or `"id":"urn:\uD800"`.
    Such a proof is now rejected with `ArgumentException` whose `ParamName` is `WitnessProofs`
    or `CurrentWitnessContent`, because no eddsa-jcs-2022 verifier can check it. Resolution is
    unchanged: a witness file containing such a proof still parses, and the proof counts as one
    invalid proof.
  - **Core `DidDocumentSerializer.Deserialize`:**
    - A malformed `publicKeyJwk` (for example `"x": 5`) now throws `JsonException`. Before, it
      threw IdentityModel's `ArgumentException` (IDX10805).
    - An unpaired surrogate in an extension value is now rejected with `JsonException`. This
      covers document, verification-method, and service extension members, `serviceEndpoint`
      map values, and unknown `publicKeyJwk` members. Before, it was accepted, and the resulting
      document then failed to serialize.
    - **Behavior change:** a did:peer:4 long form whose document contains such a value used to
      resolve to that unserializable document. It now fails to resolve (`notFound`, the existing
      did:peer:4 mapping for a malformed document).

  A second adversarial pass found more of the same, and the write side had the mirror-image
  defect. Both are fixed here:
  - **Core `DidDocumentSerializer.Deserialize` now rejects document shapes DID Core does not
    allow with `JsonException`:**
    - a verification method or service whose `id` or `type` is missing or not a string;
    - a null or non-object entry in `verificationMethod` or `service`;
    - a non-string `alsoKnownAs` entry, or a blank, null, or non-object relationship entry;
    - a `serviceEndpoint` that is missing, blank, an empty set, or a set nested inside a set
      (W3C DID Core §5.4).

    Before, these either leaked a raw `KeyNotFoundException`, `InvalidOperationException`, or
    `ArgumentException`, or were accepted and then crashed `Serialize` (`NullReferenceException`,
    or an "object cycle" error for deeply nested sets). Any other JSON-access failure on hostile
    input now also maps to `JsonException`. In did:webvh, a fetched log whose state had
    `"type": null` or a null verification method resolved as `notFound`; it now resolves as
    `invalidDidLog`. A service `type` given as a set of strings is still unsupported; it now fails
    with `JsonException` instead of a raw `InvalidOperationException`.
  - **Writers no longer publish U+FFFD in place of caller text.** `Utf8JsonWriter`,
    `JsonSerializer`, and `Encoding.UTF8` all replace an unpaired surrogate with U+FFFD silently,
    so these operations used to report success while publishing text that differed from the
    caller's input. Each now throws `ArgumentException` instead:
    - `DidDocumentSerializer.Serialize`, `SerializeToUtf8`, and through them did:webvh Create and
      Update (state and `did.json`) and did:peer:4 Create. With did:peer:4, the DID used to hash
      the altered bytes while the returned document kept the original text.
    - did:webvh log-entry parameters (for example `watchers` and pre-rotation commitments) and
      witness proofs built in code, including their `versionId`.
    - did:peer:2 Create (service blocks encoded into the DID).
    - did:ethr Update service endpoints, rejected before any RPC traffic. Before, the registry
      recorded (or was asked to revoke) EF BF BD instead.
  - **Smaller items:**
    - did:webvh `WitnessProofs` with a null entry, proof list, proof, or `versionId` now throws
      `ArgumentException("WitnessProofs")` instead of a raw `NullReferenceException` or
      `ArgumentNullException`.
    - did:ethr receipt errors no longer copy node-supplied `status` or `transactionHash` text
      (unbounded, CR/LF allowed) into exception messages.

  Maintainer review of PR #149 found two remaining gaps, and the final adversarial pass found a
  few more of the same kind. All are fixed here:
  - **Nested `serviceEndpoint` sets on the authoring path.** The reader rejected them, but
    `ServiceEndpointValue.FromSet` still built them. So did:peer:4 Create could return a DID
    whose own resolution failed with `notFound`.
    - `FromSet` now enforces W3C DID Core §5.4: it throws `ArgumentException` for a null entry or
      a nested set. It copies its entries into a list it fills itself and exposes read-only, so
      the validated set cannot change afterwards. Both writers (Core and did:peer:2) also reject a
      null or nested set entry.
    - **Behavior change:** code that built nested sets now gets `ArgumentException`. A hand-built
      did:peer:2 that encodes a nested set no longer resolves.
  - **Caller `JsonElement` contents.** `Serialize` checked modeled strings and dictionary keys,
    but wrote `JsonElement` values as-is. Ill-formed UTF-8 inside one was published as U+FFFD,
    and an escaped lone surrogate threw `JsonException` instead of the documented
    `ArgumentException`.
    - Every `JsonElement` written is now decoded first: document, VM and service extensions,
      `@context` objects, and `serviceEndpoint` maps, in Core and in did:peer:2 Create. A failure
      throws `ArgumentException`.
    - This also closes did:webvh Create/Update, which signed such a value into a resolvable log.
    - A `default(JsonElement)` also throws `ArgumentException`; before, it leaked a raw
      `InvalidOperationException`. The check walks the element iteratively, so a deeply nested
      caller element fails with a catchable exception instead of overflowing the stack.
  - **`@context` entries** must be a string or a `JsonElement`. Any other type now throws
    `ArgumentException`. Before, it was written with `ToString()`, which writes an object as a
    string and had already replaced lone surrogates before any check.
  - **Reserved service extension names.** A `Service.AdditionalProperties` key `id`, `type` or
    `serviceEndpoint` now throws `ArgumentException` from `Serialize`. Before, it produced a
    duplicate member that NetDid's own `Deserialize` rejects. In did:peer:2 Create, an extension
    key that collides with an encoded member after abbreviation (`id`, `t`/`type`,
    `s`/`serviceEndpoint`, or another extension) is also rejected. Before, it overwrote the
    member, so the DID encoded a different service than Create returned.
  - **did:peer:2 and did:peer:4 resolution** now decode the embedded JSON as strict UTF-8. Before,
    the decode was lossy, so ill-formed bytes resolved as U+FFFD.
  - **did:ethr Update:** a null service endpoint now throws `ArgumentException` instead of a raw
    `ArgumentNullException`.
  - **did:peer:2 service blocks are now read with the same consumption rules as Core.** Each of
    these makes resolution fail with `invalidDid`:
    - a duplicate member (it was silently last-wins, against the #121 rule);
    - an escaped lone surrogate (the resolved document could not be serialized);
    - a reserved or colliding key after abbreviation expansion, such as `serviceEndpoint` next
      to `s`, or `r` next to `routingKeys`;
    - a null or non-string `t` or `id`;
    - a missing `s`.
  - **Writers reject null required members, null list entries, and duplicate names.** In each
    case `Serialize` used to emit JSON null, crash with `NullReferenceException`, or emit a
    member twice, all of which NetDid's own `Deserialize` rejects. Each now throws
    `ArgumentException`:
    - a null verification-method or service `id`/`type`, or a null `alsoKnownAs` entry. With
      did:peer:4, Create could return a DID that then resolved as `notFound`.
    - a null entry in `verificationMethod`, `service`, or a relationship list;
    - two keys with the same text in a caller dictionary that uses a non-ordinal comparer. This
      applies to document, verification-method, and service extensions, and to endpoint maps.
      Before, the document-level copy silently kept only one of the two values.
  - **Caller `JsonSerializerOptions` now produce a DID document.**
    `DidDocumentSerializer.Serialize` and `SerializeToUtf8` with caller options used to serialize
    an internal wrapper by reflection (`{"Document":{"Id":{"Value":...`). That output had no
    `@context`, no production rules, and no UTF-16 checks. Now NetDid's converters always come
    first, the caller's formatting settings (`WriteIndented`, `Encoder`) are honored, and the
    effective options are cached per caller instance.
    - The caller's options are locked on first use, as System.Text.Json itself does, so a later
      change throws instead of being silently ignored by the cache.
    - A caller `TypeInfoResolver` cannot replace NetDid's converters.
  - **`publicKeyJwk` keeps every public member and never a private one.**
    - Before, the writer kept only `kty`/`crv`/`x`/`y`, so an RSA `JsonWebKey2020` key lost `n` and
      `e`. It now writes the RFC 7517/7518/8037 public members: `kty`, `crv`, `x`, `y`, `n`, `e`,
      `kid`, `alg`, `use`, `key_ops`, `x5u`, `x5c`, `x5t`, `x5t#S256`.
    - Private members (`d`, `p`, `q`, `dp`, `dq`, `qi`, `oth`, `k`) and unknown members are never
      written.
    - **Behavior change:** `kty` is required. A JWK whose `kty` is missing or empty throws
      `JsonException` on read and `ArgumentException` on write. A null `key_ops` or `x5c` entry is
      also rejected on read, so every JWK that is read can be written again.
  - **DIDs and DID URLs with a trailing or embedded newline are rejected.**
    - `DidParser` anchored with `$`, which in .NET also matches before a final `\n`, so
      `did:example:123\n` was a valid `Did`. It now anchors with `\z`.
    - DID URL path, params, query, and fragment no longer accept raw whitespace or control
      characters (RFC 3986).
    - Relative `#fragment` references follow the same rule in `IsValidDidReference`.
    - **Behavior change:** such strings now throw `InvalidDidException` (or fail `IsValid`,
      `ParseDidUrl`, and `IsValidDidReference`).
  - **Last null-member and depth gaps:**
    - A null `serviceEndpoint` or a `default(Did)` controller now throws `ArgumentException`
      instead of being written as JSON null.
    - did:peer:2 Create rejects a null service type or endpoint with `ArgumentException`.
      Before, it crashed with `NullReferenceException` or `ArgumentNullException`.
    - A did:peer:2 service block nested deeper than 62 levels now fails with `invalidDid`. Once
      embedded in the document, a deeper block exceeds the serializer's 64 levels, so the
      resolved document could not have been written again.
  - **DID Core id and URI syntax, on read and on write.** Before, none of the following was
    checked:
    - **DID URLs** follow RFC 3986, which DID Core §3.2 names for path, query and fragment. Raw
      non-ASCII, invisible Unicode format characters (for example U+202E, U+200B, U+FEFF),
      characters such as `<` `"` `{` `|` `\`, and malformed `%` escapes are now rejected in DID URLs
      and in relative DID URLs. Percent-encoded text is still accepted.
    - **Relative DID URLs** (§3.2.2: they "MAY contain relative path components, query
      parameters, and fragment identifiers") are valid ids and references: `#key-1`, `/keys/1`,
      `keys/1#k`, `?versionId=1#key-1`. They are resolved against the DID by RFC 3986 §5, with
      the DID's `<method>:<method-specific-id>` as the authority, so `keys/1#k`, `/keys/1#k`,
      `./keys/1#k` and `<did>/keys/1#k` name one resource. A network-path reference
      (`//host/x`) is rejected: it replaces the DID itself, so it never names a resource of this
      document. `DidParser.IsValidDidReference` accepts every relative form (it used to accept
      only `#fragment`).
    - **Document consumption and production** enforce the DID Core rules for:
      - verification method ids and relationship references (absolute or relative DID URLs,
        §5.2);
      - service ids (URIs, §5.4) and their uniqueness (§5.4: "A conforming producer MUST NOT
        produce multiple service entries with the same id"; "A conforming consumer MUST produce
        an error if it detects multiple service entries with the same id");
      - serviceEndpoint strings (URIs, §5.4);
      - `alsoKnownAs` entries (URIs, §5.1.3).

      Violations throw `JsonException` on read and `ArgumentException` on write. Ids are
      compared after RFC 3986 resolution against the DID, with one documented compatibility
      exception: NetDid's bare-id shorthand, one plain segment such as `files` (issue #136),
      still means `#files`, where RFC 3986 alone gives `<did>/files`. So `x`, `#x` and `<did>#x`
      are one id, and `x` and `/x` are two. Duplicate detection, fragment and `?service=`
      dereferencing, and `DefaultVerificationRelationshipResolver` all use this one comparison.
    - **did:peer:2** rejects duplicate service ids on Create (`ArgumentException`) and on Resolve
      (`invalidDid`), including an explicit `#service` next to an auto-generated one.
    - **did:ethr service endpoints** are decoded like ethr-did-resolver: strict UTF-8 (the
      service is skipped otherwise, where NetDid used to decode lossily), then JSON with the raw
      string as fallback. A JSON object becomes a map, and an array of URI strings and maps
      becomes a set; NetDid used to keep every value as a URI string. A value DID Core cannot
      represent drops only that service. `UpdateAsync` rejects a new endpoint the resolver
      would drop, and revoking any value already on-chain still works.
    - **Behavior change:** documents, DID URLs and did:ethr service values that break these DID
      Core rules are now rejected or dropped. The DIF did:webvh vector replay is identical before
      and after this change.
  - **Final adversarial pass on the id/URI rules.** It found gaps in the rules above; all are
    fixed here:
    - **Absolute URIs** follow RFC 3986 `scheme ":" hier-part`. `[` and `]` are accepted only
      around an IP-literal host, which must be an IPv6 address or an IPvFuture
      (`http://[::1]:8080/x`, `http://[v1.fe80::a+en1]/`), and `//` always starts an authority,
      never a path. Before, `https://ex[ample.com`, `https://example.com/a[b]`, `http://[foo]/`
      and `http://host:abc` passed as service endpoints and `alsoKnownAs` entries.
    - **The bare-id shorthand** is one plain segment with no `:`, `/`, `?` or `#`. Before, a
      real relative reference such as `/files`, `?service=x` or `a/b` counted as the shorthand
      and was read as `#/files`, `#?service=x` or `#a/b`; it now keeps its RFC 3986 meaning (see
      relative DID URLs above). A network-path reference such as `//evil.example/x` was also
      read as the shorthand; it is now rejected (`JsonException` on read, `ArgumentException` on
      write).
    - **Fragment dereferencing** (`<did>#x`) compares ids with the same normalization as
      `?service=` and duplicate detection. Before, it matched on the fragment alone, so a
      verification method, embedded method or service whose id belonged to another DID
      (`did:other:1#x`) could be returned in place of the document's own `#x`.
    - **did:peer:2 Create and Resolve** apply every Core producer rule: id and URI syntax, and
      unique service ids after normalization. Before, the local check compared raw ids, so a
      bare `service` id beside the auto-generated `#service` passed, and an invalid service id or
      endpoint minted (or resolved) a DID whose document NetDid could not serialize. Create
      throws `ArgumentException`; Resolve returns `invalidDid`.
    - **did:webvh `did.json`:** a service whose id is in the parallel did:web form
      (`did:web:example.com#whois` or `#files`) is now the override there, so the projection no
      longer adds a second implicit service with the same id. Create and Update build `did.json`
      before signing, so an invalid projection (two services that collapse to one id under
      did:web) throws `ArgumentException` before any signature is produced.
    - **did:ethr service names** follow ethr-did-resolver's grammar
      (`^did/svc/(\w+)(/\w+)?(/\w+)?$`, typed by the first segment). Every `did/svc/` event is
      still counted. Before, NetDid took the whole suffix as the type (`did/svc/Hub/x` was typed
      `Hub/x`) and resolved names the reference resolver ignores.
    - **did:ethr JSON service values with a duplicate member** keep the last value at the first
      position, as `JSON.parse` does. Before, NetDid dropped the service.
    - **did:ethr `UpdateAsync`** rejects, before any RPC traffic, an `AddServices` entry whose
      `ServiceType` is not one `[A-Za-z0-9_]+` segment, and an `AddAttributes` entry with a
      `did/svc/` name or value that ethr-did-resolver would drop. Revoking any value already
      on-chain still works.
  - **A last adversarial pass over those fixes** found the following; all are fixed here:
    - **Id comparison cost.** Duplicate detection and fragment and `?service=` dereferencing no
      longer build `<did>#x` for each id they compare. A did:peer DID embeds its whole document,
      so that cost grew with services × DID length: one hostile 446 KB did:peer:2 allocated 7 GB
      during resolution, and a 1 MB one killed the process. The cost now follows the ids. The
      relationship-scoped fragment lookup also no longer searches every verification method
      once per relationship entry.
    - **did:peer:4 placeholder DID.** A template that names a DID (the spec forbids an input
      `id`, but NetDid has always contextualized one) now has it rewritten in verification
      method and service ids, as in references, so the document's own references dereference.
      Both rewrites require a DID boundary: a reference to `did:example:abcd#k` is no longer
      rewritten as if it were under `did:example:abc`.
    - **did:ethr labels are decoded like ethr-did-resolver.** bytes32 attribute names and
      delegate types are strict UTF-8 (they were ASCII, with `?` for any other byte). An event
      whose label is not valid UTF-8 is filtered out of the DID history, as the reference does:
      it still links the history walk, but is not counted toward `#delegate-N`/`#service-N` and
      sets no `versionId`, `updated` or `nextVersionId`. Public API:
      - `Erc1056EventParser.Parse` returns the new `FilteredEvent` for such an event.
      - `AbiDecoder.DecodeDelegateChangedData` and `DecodeAttributeChangedData` return the
        strict-UTF-8 label, or null when it is not valid UTF-8.
      - `AbiDecoder.TryDecodeBytes32AsUtf8` is new.
    - **Ordinal prefix checks on untrusted text.** ICU ignores NUL in culture-sensitive
      comparisons, so `"d\0id/svc/x"` counted as a did:ethr service event, a did:webvh proof
      `verificationMethod` of `"d\0id:key:z…"` passed the `did:key:` check (yielding a bogus key,
      not a match), and a verification method type `"Ecdsa\0Secp256k1…"` got the secp256k1
      JSON-LD context. All three now compare ordinally.
  - **Maintainer review round 2 of PR #149** found two more gaps; both are fixed here:
    - **Relative DID URLs were rejected.** The identifier rules above first accepted only
      absolute DID URLs, `#fragment` and the bare shorthand, so the conforming relative forms of
      DID Core §3.2.2 (`/keys/1`, `keys/1#k`, `?versionId=1#key-1`) threw on read and write. They
      are now accepted and compared by RFC 3986 resolution, as described above.
      `DefaultVerificationRelationshipResolver` had its own normalization, which read `/keys/1`
      as `<did>#/keys/1` and cost entries × DID length; it now uses the shared comparison.
    - **did:peer Create returns the document its DID encodes.** did:peer:2 Create encoded
      `Services` by enumeration but built and validated its document through the indexer, and
      read `Keys` twice. A caller `IReadOnlyList` whose reads disagree therefore got a DID that
      resolves to `invalidDid` while Create reported a valid document. Create now reads each list
      once, encodes once, and returns that DID resolved. That also runs the producer checks;
      failures throw `ArgumentException`. did:peer:4 Create builds its document from the JSON it
      hashed instead of re-reading `InputDocument`. For ordinary input the result is unchanged.
    - The adversarial pass over these fixes found more; all are fixed here:
      - **`?service=` selects by fragment.** The value names a service by its fragment
        (`?service=agent/v1` selects `#agent/v1`, as on `main`); it is never resolved as a path.
        The first version of the fix above routed it through RFC 3986 resolution and lost such
        services.
      - **A DID URL with a path and a fragment names `<did>/path#fragment`.** The fragment step
        ignored the path, so `<did>/k#x` returned the method `#x` (possibly from another
        relationship, with another key), and `<did>/other#x` returned it too. This predates the
        PR for absolute ids; relative path ids made it reachable from more documents.
      - **An id that is no URI reference never matches a valid one.** A network-path query such
        as `//evil#k` was compared as written, so `DefaultVerificationRelationshipResolver`
        authorized it against the controller's own `<did>//evil#k`.
      - **did:peer:2 follows the DIF spec's abbreviation rules.** Member names are abbreviated at
        every depth (`type`, `serviceEndpoint`, `routingKeys`, `accept` become `t`, `s`, `r`,
        `a`, also inside `serviceEndpoint`), and only the type value `DIDCommMessaging` becomes
        `dm`. NetDid used one table for names and values and did not recurse. It therefore could
        not produce the spec's own example DID, resolved it with `a`/`r` endpoint keys instead of
        `accept`/`routingKeys`, read a type `t` back as `type`, and read a member `dm` as
        `DIDCommMessaging`. Create now produces the spec's example DID byte for byte.
        **Behavior change:** Create refuses a name that would resolve as another (`t`, `s`, `r`,
        `a`) and the type `dm` (`ArgumentException`), since neither can be published as written.
      - **did:peer:2 service ids.** The DIF spec says "service id attributes MUST be relative" and
        generates an id only when none is set. Create used to drop an explicit id without a
        leading `#` (`svc`, `/svc`) and replace it with `#service`; it now keeps it.
        **Behavior change:** an absolute service id throws `ArgumentException` on Create (it was
        silently replaced) and makes Resolve return `invalidDid`.
      - **did:peer:2 key strings.** A `MultibasePublicKey` containing `.` (the segment separator)
        added keys or services the caller never declared. It now throws `ArgumentException`, as
        does a null key entry.

- **did:webvh resolution now rejects log entries dated more than 5 minutes in the future**
  (issue #131). did:webvh v1.0 Read step 4 says an entry's `versionTime` "MUST NOT be more than
  a small, implementation-defined tolerance in the future relative to the resolver's current
  time" (SHOULD be no more than 5 minutes), and that entries beyond it "MUST cause resolution to
  fail". NetDid only checked that entries were in increasing order, so a log dated days or years
  ahead resolved even though conforming resolvers reject it.
  - Every validated entry, genesis included, must now be at most 5 minutes ahead of the
    resolver's clock. Exactly 5 minutes is accepted. The tolerance is fixed, not configurable.
  - Resolution returns `invalidDidLog` for such a log. A `versionId`/`versionTime` request for an
    earlier, valid entry still succeeds, as spec Read step 11.2 requires, but a deactivation that
    appears only in the future-dated entries is not reported for it.
  - Each resolution reads the clock once and uses that reading for both of its validation passes.
  - **Behavior change for Update and Deactivate:** a supplied log whose latest entry is more than
    5 minutes ahead of the clock now throws `LogChainValidationException` (the log is invalid)
    instead of `ArgumentException`. A latest entry at most 5 minutes ahead is still a valid
    log. If the next whole second after it can't be reached within the 2-second authoring wait,
    the log can't be appended to yet and keeps the issue #127 `ArgumentException`.
  - **Validity now depends on the clock.** A log rejected now is accepted once the resolver's
    clock is within 5 minutes of its entries. Keep writer and resolver clocks synchronized:
    - A resolver whose clock runs more than 5 minutes slow rejects freshly updated DIDs until it
      catches up.
    - A writer whose clock runs fast publishes entries that resolvers with correct clocks reject
      until real time reaches them. NetDid never writes past its *own* clock, so it cannot detect
      this. Appending a new entry cannot repair such a log, because every later entry must be
      later still. Wait, or republish the log without the rejected entries.
    - Failed resolutions are not cached. A successful historical resolution is cached as it was
      computed, so a deactivation that became valid after the resolution appears once the TTL
      expires, as with any deactivation published after the cache was filled.
  - The DIF compliance-vector replay is unchanged except that `negative-versiontime-future` is
    now rejected by this rule. Before, it was rejected only because the vector's entries are also
    out of order. Regression tests: `Issue131VersionTimeFutureSkewTests` (22 cases).

- **did:webvh implicit `#files` / `#whois` services and path dereferencing** (issue #136).
  Successful current and historical resolution now projects both spec-defined services when the
  controller has not supplied a relative or absolute override: `#files` uses `relativeRef` and the
  DID-to-HTTPS resource directory, while `#whois` uses `LinkedVerifiablePresentation`, the Linked-VP
  context, and `<resource-directory>/whois.vp`. Bare `files` / `whois` shorthand accepted by Core is
  canonicalized to those fragment ids in projected output. Root DIDs omit `.well-known`;
  deployment-path and encoded-port DIDs preserve their path/port. The same projection brings
  generated parallel `did.json` artifacts into compliance, while signed `did.jsonl` state and
  Create/Update result documents remain unchanged. `DefaultDidUrlDereferencer` now routes
  `<did>/path` through `#files`
  and `<did>/whois` through `#whois`, returning the constructed HTTP(S) URL as `text/uri-list`;
  controller-defined endpoint overrides take precedence, while injected `relativeRef`, authority,
  control-character, and deployment-base escapes are rejected or kept within the selected service.
  URI-set endpoints return every safely constructed URL; structured endpoints and unsupported
  schemes fail with the `invalidDid` code required by did:webvh v1.0. Other DID methods retain
  their prior bare-path behavior even if they define services named `#files` or `#whois`.
- **DID URL service endpoint fragment preservation.** Across all DID methods, explicit `?service=`
  and `?serviceType=` URI-list dereferencing now preserves a fragment already present on the
  selected service endpoint when resolving a path or `relativeRef`, matching the existing public
  dereferencer contract. Encoded fragments in `relativeRef` cannot override it. Previously, RFC 3986
  relative resolution silently dropped or combined that endpoint fragment.

- **did:webvh `did-witness.json` now interoperates — spec wire format for witness proofs**
  (issue #135, Critical; surfaced by the #134 DIF compliance-vector replay). Two divergences
  made every witnessed did:webvh DID non-interoperable in both directions:
  - the per-version member was written and read as `proofs`; did:webvh v1.0 and all six
    reference implementations use **`proof`** (`WitnessValidator.SerializeWitnessFile` /
    `ParseWitnessFile`);
  - witness proofs were verified against the log entry serialized without its proof; the spec
    defines them as `eddsa-jcs-2022` proofs over the **`{"versionId": "..."}`** input document
    (confirmed empirically against the ts, rust, java and dart suite vectors). The `versionId`
    embeds the entry hash that chain validation independently recomputes, so an approval still
    binds the full entry content.

  DIF-suite replay evidence: witnessed happy-path acceptance went from 0/10 to 10/10
  (`witness-threshold` and `witness-update` × ts/rust/java/java-eecc/dart), and the two
  witness negative vectors are now rejected by real threshold logic instead of vacuously at
  parse time. Known-answer fixtures from the suite (ts implementation) are committed as
  regression tests (`Issue135WitnessInteropTests`), closing the self-generated-test blind spot
  for this format (#95, #135).

  **Breaking (wire compatibility):** a `did-witness.json` published by an earlier NetDid
  release is invalid under the corrected format — its proofs were minted over the wrong signed
  document, so no key rename can rescue them; affected DIDs must have their witness proofs
  re-collected. If an external witness toolchain produced spec-conformant proofs that NetDid
  merely stored under the legacy `proofs` key, renaming that member to `proof` in the
  published file restores validity. **`Update`/`Deactivate` now throw `ArgumentException`
  when a supplied `CurrentWitnessContent` cannot be parsed** (including the legacy `proofs`
  dialect, rejected as an explicit migration tripwire) instead of silently publishing a
  witness artifact stripped of the existing proofs; retry with the file fixed, or omit
  `CurrentWitnessContent` to publish only the supplied `WitnessProofs`.

- **did:webvh witness validation follows the spec's proof-wise algorithm** (adversarial
  review of the #135 fix). A version's approvals may legitimately be split across
  duplicate-`versionId` witness-file entries — the ts reference implementation authors one
  entry per proof — and are now aggregated in both validation and
  `MergeWitnessProofs` (which previously kept only the last duplicate, shedding proofs on
  republish). Witness proofs must carry `proofPurpose: assertionMethod` to count, matching
  the reference resolvers' threshold arithmetic. Proof-less entries (`versionId` only, a
  transient state the spec anticipates) and proofs without the optional `created` member now
  parse instead of invalidating the whole file; a proof with a null `Created` serializes
  without the member rather than as JSON `null`.

- **did:webvh witness trust boundary hardened** (PR #143 review rounds 2–3).
  - Witness proofs are verified through DataProofsDotnet's `DataIntegrityProofPipeline` with
    their **complete wire configuration**: signature-bound members outside the modeled set
    (`id`, `expires`, `nonce`, extensions) are honored during verification and preserved
    byte-for-byte on republish, and an unsigned member injected into a wire proof now fails
    verification instead of being truncated away. Callers ingest complete externally produced
    proof objects through the new duplicate-rejecting `DataIntegrityProofValue.Parse(string)` or
    `FromJson(JsonElement)` factories; modeled authorization fields and preserved raw JSON are
    derived from the same object, while the raw setter remains internal.
  - A witness proof's verificationMethod must use the spec's strict
    `did:key:<multibase>#<multibase>` form; the bare-DID form is no longer counted (conforming
    resolvers discard it).
  - A configured candidate carrying `previousProof` is verified with its complete same-version
    dependency closure. Dangling, ambiguous, repeated, and cyclic references fail closed. A
    dependency may be signed by an unconfigured key because it supplies Data Integrity context,
    but only the configured candidate signer can contribute a threshold approval; every proof
    actually processed by the pipeline is charged to the resolution budget. Positive dependency
    verdicts are memoized only after the complete closure succeeds, preventing an individually
    valid child of an invalid ancestor from poisoning a later policy check.
  - `CurrentWitnessContent` is consumed whenever supplied — with or without a new
    `WitnessProofs` batch — republished in the artifact, and rejected with `ArgumentException`
    when unparseable instead of being silently ignored.
  - `MergeWitnessProofs` **appends** same-version proofs (witness collection is incremental)
    and deduplicates semantically identical complete proof objects by JCS-canonical JSON. Thus
    parser provenance, formatting, and property order cannot create duplicates, while signed
    extension members remain part of proof identity. Replacement could sink an already
    threshold-satisfying version below its threshold.
  - Caller-supplied `WitnessProofs` collections (outer and nested lists) are snapshotted
    exactly once at each public operation boundary, before any await, closing the
    changing-enumerator TOCTOU.
  - Witness verification work is bounded and near-linear: the file is indexed once per resolution,
    each repeated effective policy object is validated once, configured signer membership is
    indexed once per validation pass, signer coverage cursors advance monotonically instead of
    rescanning every version suffix, and dependency materialization orders only the selected
    closure instead of rescanning its full proof bucket. Cancellation is checked around bounded
    JSON/JCS operations and throughout library-owned indexing and traversal loops. JCS-invalid
    proof data is treated as an invalid proof instead of escaping as `notFound` or invalidating an
    independently valid historical prefix. One
    resolution-local proof-verdict and crypto-budget ledger is shared across the requested-prefix
    and deactivation-tail passes; it is neither a process singleton nor reset per pass. The
    configurable budget fails closed when exhausted
    (default `DefaultMaxWitnessProofVerifications` = 1024). Direct construction uses the new
    `DidWebVhMethod` overload; DI uses the additive three-parameter `AddDidWebVh` overload that
    accepts both controller- and witness-proof budgets. Existing signatures retain both defaults.

- **did:webvh witness-file parse failures are now diagnosable.** `ParseWitnessFile` rejects
  duplicate JSON members outright (same trust-boundary rule as the log-entry parser, #101),
  rejects non-string `versionId` values (previously a crash through `Update`/`Deactivate`
  merging), narrows its blanket `catch` to the JSON-access exception set, and reports the
  parse reason through a new overload; `DidWebVhMethod` logs that reason wherever a witness
  file is consumed, so a malformed file no longer surfaces as a bare
  `witnessValidationFailed` with no diagnostic. The reason is bounded by construction (type
  name plus numeric position, or fixed library text) — exception messages are never echoed,
  since System.Text.Json embeds hostile member names in them.
- **W3C conformance report: one statement id named two statements** (surfaced by the xUnit v3
  migration, issue #144). "ContentType is set on successful dereference" and "Unsupported Accept
  returns representationNotSupported" both recorded `7.2-10`. The report shows one description
  and one result per method for each id, so which statement appeared depended on test
  execution order. The merged row also showed did:key PASS for the `representationNotSupported`
  statement, which is never tested for did:key. That statement is now `7.2-13`, and generating the
  report fails the run if one id carries two descriptions.

### Added

- **did:webvh compliance-vector harness and divergence report** (issue #134). New
  `tools/NetDid.Tools.WebVhVectors` replays the DIF
  [`didwebvh-test-suite`](https://github.com/decentralized-identity/didwebvh-test-suite)
  committed vectors through `DidWebVhMethod` offline, via a file-backed `IWebVhHttpClient`,
  and writes `tasks/webvh-vector-divergence.md`. The suite is cloned on demand rather than
  vendored (`--suite <path>`, default `tools/NetDid.Tools.WebVhVectors/suite`, gitignored),
  pinned in the report by commit so runs are reproducible; the report carries no generation
  timestamp, so re-running yields a byte-identical file. Library behaviour is unchanged —
  this adds tooling and documentation only, no `src/` changes and no new tests.

  The run covers 88 happy-path replays (13 scenarios × 6 implementations, including
  historical versions) and 21 negative vectors. Two results are worth calling out.
  **Positive:** 63 foreign logs authored by `ts`, `rust`, `java`, `java-eecc` and `dart` were
  accepted with zero rejections attributable to a hash or signature mismatch. Because
  resolution recomputes the SCID and every entry hash (`LogChainValidator.cs:136-145`, `:194`)
  and verifies `eddsa-jcs-2022` proofs, this is the first independent confirmation that our
  wire format interoperates — evidence the existing self-generated tests structurally cannot
  produce (see issue #35). **Security:** all 21 negative vectors were rejected, including
  path traversal, percent-encoded traversal, and percent-encoded IP-literal SSRF probes
  against `127.0.0.1` and the `169.254.169.254` cloud metadata endpoint.

  Divergences found and filed: #135 (`did-witness.json` read/written with `proofs` where the
  spec and all six implementations use `proof` — no witnessed DID interoperates in either
  direction), #136 (implicit `#files`/`#whois` services neither materialized nor resolvable),
  #137 (`didDocumentMetadata` omits `scid`/`versionNumber`), #138 (`updated` omitted at
  version 1), #139 (malformed identifiers reported as `notFound` rather than `invalidDid`).

## [3.1.0] - 2026-08-03

### Added

- **`did:ethr`: archive-node requirement documented; `EthrRpcAutoConfig` opt-in endpoint
  auto-configuration with historical-logs probing** (issue #119). did:ethr resolution replays
  the full ERC-1056 event history, so the configured `RpcUrl` must serve historical
  `eth_getLogs` (archive-grade) — a requirement that free public endpoints often fail while
  still answering liveness calls. This is now documented at every point a user supplies an
  `RpcUrl` (`EthereumNetworkConfig.RpcUrl` and `KnownNetworks` XML docs, README did:ethr and
  DI sections, PRD §8.9). New static `EthrRpcAutoConfig.ConfigureAsync` (in
  `NetDid.Method.Ethr`; no new package, no added dependencies) turns candidate public
  endpoints — the built-in `DefaultCandidateEndpoints` for mainnet/Sepolia/Gnosis/Polygon/
  Aurora/Energy Web Chain (the official deployments that are live with verifiable probe
  data; the deprecated/defunct or unverifiable rest take caller-supplied candidates), or
  a caller-supplied map — into ready-to-use `EthereumNetworkConfig`s: per network, candidates
  are probed sequentially (first pass wins) with an `eth_chainId` identity check plus an
  exact-block `eth_getLogs` query (the same query shape resolution itself issues, so
  provider range caps cannot false-reject) for the earliest on-chain-verified registry
  event on each network (mainnet: block 7,049,729, 2019-01-11), mirroring
  the reference-resolver maintainer's probing approach. Endpoints returning empty logs for
  the known-old probe (pruned/non-archive), reporting the wrong chain, failing transport, or
  exceeding the per-endpoint timeout (default 10 s) are discarded with an actionable log
  message; networks with no passing candidate are omitted from the result; networks without
  probe data pass on chain-ID alone and are logged as unverified for archive depth. Probing
  reuses the existing hardened RPC client (response caps, bounded error extraction, 30 s
  per-request bound), snapshots caller-supplied collections at entry (by enumeration, so a
  hostile `ICollection` fast path cannot substitute contents), propagates caller
  cancellation while containing per-endpoint failures (including a throwing client factory
  or `Dispose` on the injectable seam), and logs only fixed library-owned text. From the
  adversarial review: a probe pass requires a returned log **matching** the probe (registry
  address, ERC-1056 event signature, identity topic, exact probed block, case-insensitive) — a bare non-empty
  count would have accepted providers that clamp `fromBlock` to their retained range;
  failure logs carry exception **type names** only, never the exception object, because a
  remote endpoint controls inner-exception text (duplicate-JSON-key `ArgumentException`
  quotes the attacker's key); a refusal-shape failure during the historical step names the
  archive cause; `perEndpointTimeout` is validated against `CancelAfter`'s ~49.7-day
  ceiling; the shipped default-endpoint map is deep-immutable. From the maintainer's PR
  review (round 2): probes target each network's **earliest** verifiable event as a single
  exact block — the original 2020-era mainnet window approved endpoints pruned before
  block 10M that cannot resolve real 2019 DIDs, and the 41-block range could false-reject
  providers with tight range caps that resolution never needs; log lines identify
  endpoints by **scheme + host only** (RPC URLs routinely carry credentials in userinfo,
  path, or query — none of it reaches logs on any outcome, pinned by sentinel-secret
  tests); and input snapshotting is cancellable and bounded (64 network entries, 16
  candidates per network, truncation logged). Round 3: the probe request now uses the
  resolver's own topic0 signature OR-list (a wildcard scan is a different request class
  some providers limit) and validates the returned topic0; caller-controlled map KEYS
  are never logged raw either — skipped entries are identified by map ordinal, resolved
  ones by canonical catalogue name; cancel-then-throw from a hostile candidate
  enumerator propagates as `OperationCanceledException` (caller-token-priority catch);
  and `KnownNetworks.All` is partitioned exactly between shipped defaults and the
  documented `NetworksWithoutDefaults` exclusion map (test-pinned), with the issue-#119
  scope narrowing to the six live probeable deployments recorded on the issue itself.
  Probing verifies
  availability/depth only — a passing endpoint remains a single untrusted RPC node; the
  documented integrity model is unchanged. Probe data is structured for later alignment
  with the maintainer's companion auto-config list once published.

- **`did:ethr`: opt-in finalized ERC-1056 event-history cache** (issue #118). Long-lived
  `DidEthrMethod` instances can now reuse the immutable part of an identity's event history instead
  of issuing one sequential `eth_getLogs` call per historical change block on every resolution.
  `NetDidBuilder.AddDidEthr(..., cacheFinalizedEventHistory: true)` enables the feature; the default
  remains off. The default RPC client queries `eth_getBlockByNumber("finalized")` through the new
  optional `IEthereumFinalityRpcClient` capability and gracefully retains the full uncached walk on
  chains/endpoints that reject or omit the tag. Cache keys bind chain ID, registry, and identity;
  only blocks at or below the finalized watermark are stored, while every later head block is
  fetched again and newly observed changes apply immediately. The cache stores frozen raw logs and
  re-runs the existing registry, identity, block, canonical `logIndex`, parser, and `previousChange`
  fail-closed validations on every read, including full cached-chain linkage through genesis. A
  corrupt cached prefix resolves as `internalError`, never as a partial DID Document. The cache is
  resolver-owned so unrelated application cache writers cannot forge a structurally valid history;
  it skips empty histories, refuses stale concurrent watermark regressions, enforces the existing
  5,000-event / 32 MiB per-entry bounds before cached ABI decoding, and has a hard 64 MiB aggregate
  size limit with correctness-safe eviction.

- **`did:ethr`: `didDocumentMetadata.updated` and `nextUpdate`** (issue #117). Resolution
  metadata now matches the reference `ethr-did-resolver`: `updated` carries the ISO 8601 UTC
  block time (whole seconds, e.g. `2021-03-22T18:14:29Z`) of the last applied change whenever
  `versionId` is reported — on current and historical resolution alike — and historical
  (`versionId`/`versionTime`) queries report `nextUpdate` beside the existing `nextVersionId`.
  Genesis documents (no events) omit all four fields; `deactivated` merges alongside them.
  Block timestamps already fetched during resolution (the `versionTime` walk, the requested
  `versionId` block) are reused; otherwise at most two additional `eth_getBlockByNumber` calls
  run under the existing overall resolution deadline with the same bounded-await cancellation
  discipline. Verified live against the maintainer's 14 comparison DIDs across mainnet,
  Sepolia, Gnosis, Polygon, and Aurora: 14/14 `updated` values match the reference resolver's
  recorded output, with historical `nextVersionId`/`nextUpdate` consistency on every DID.
  Hardening: node-supplied block timestamps beyond `DateTimeOffset`'s representable range
  (after `9999-12-31T23:59:59Z`) now fail closed as `internalError` at every conversion site —
  previously such values silently wrapped to pre-1970 instants on the historical paths, which
  could mass-expire delegates/attributes in a historical document.
  From the PR review: the canonical form now holds at every externally consumed surface, not
  just the in-memory model — `DidDocumentMetadata.Created`/`Updated` use whole-second UTC
  serialization, while `VersionTime` preserves meaningful fractional precision so methods such
  as `did:webvh` do not lose version identity. Parsing requires an explicit UTC or numeric offset
  and normalizes the resulting value to offset zero. `ToPropertyDictionary()` (the dereferencing
  `ContentMetadata` map) exposes those timestamps as UTC strings instead of `DateTimeOffset`
  objects. **Behavior
  change:** dereferencing-metadata consumers that cast `created`/`updated`/`versionTime` map
  values to `DateTimeOffset` must now parse the string; default JSON serialization of document
  metadata switches from `+00:00` to `Z` form (spec-normalized, and what the reference
  resolver emits). Genesis-shape clarification: an unregistered DID (no events) omits all four
  version fields, while a `versionId=0` query on a DID with later history omits
  `versionId`/`updated` but reports `nextVersionId`/`nextUpdate` — both shapes are
  regression-pinned.

### Changed

- **`did:webvh`: NetDid now authors whole-second `versionTime`s and never authors future
  time; write operations on a future-dated log fail honestly** (issue #127, follow-up to
  PR #126's residual). DID Core §7.3 mandates whole-second `created`/`updated` in resolution
  metadata, so versions distinct only sub-second could not be identified by those fields — a
  serialized `updated` fed back as `?versionTime=` mis-selected or returned `notFound`.
  Create now truncates the current UTC instant to a whole second. Update/Deactivate use the
  current whole second when it is strictly later than the supplied log's latest entry, and
  otherwise *wait* for the next whole second to actually arrive
  before stamping it — the did:webvh update rules require the entry timestamp to be the
  retrieval time or before, so the old one-tick advance (which manufactured future time) is
  gone and no authored `versionTime` is ever later than the authoring clock. For
  NetDid-authored logs, `created`/`updated`/`versionTime` now coincide exactly and `updated`
  round-trips as a version selector (regression-pinned, including the authored-not-later-
  than-observation invariant on a deterministic injected clock). Behavior changes: authored
  `versionTime`s no longer carry fractional seconds (wire format unchanged — whole-second
  values always serialized without a fraction); a same-second burst throttles to ~1 write
  per second. One monotonic deadline bounds the aggregate authoring wait at 2 seconds across
  every retry, including when UTC stalls or moves backward. Update **and** Deactivate now throw
  `ArgumentException` when the next strictly increasing whole-second timestamp cannot be reached
  within that aggregate budget (previously such logs were appended to by stamping future time) —
  retry once the clock advances; appending past a future-dated head
  without authoring future time is impossible, so an honest failure replaces a false
  success (a log whose head is the maximum representable timestamp is permanently
  un-appendable). Read-side enforcement of the spec's future-skew rejection rule is tracked
  separately (#131). Reading logs authored by other implementations is unchanged: fractional
  `versionTime`s are still preserved, selected, and re-serialized at full precision; for
  those logs `created`/`updated` remain informational only — `versionTime`/`versionId` are
  the only version selectors, now documented on `DidDocumentMetadata` (and the
  silent-earlier-version mis-selection from feeding `updated` back is regression-pinned).

### Fixed

- **`did:ethr`: RPC infrastructure failures now resolve as `internalError`, not `notFound`**
  (issue #116). Pruned/non-archive or hostile-node detection, transport errors, internal
  timeouts, and any other failure while consuming RPC data previously surfaced as
  `resolutionMetadata.error = "notFound"` — a spec-defined statement that the DID does not
  exist — inviting callers to purge caches or reject credentials when the correct reaction is
  "retry against an archive node". These now return `internalError`, with a fixed,
  library-owned `message` in the resolution metadata (mirroring the reference
  `ethr-did-resolver`'s `message`-beside-`error` shape) that distinguishes a pruned/incomplete
  history from a generic RPC failure. Exception text arriving through injectable seams is never
  exposed — the pruned-history category is identified by an internal sealed exception type
  (trusted provenance), not by message content. A genuinely unregistered identity still
  resolves to the ERC-1056 genesis document with no error; `invalidDid`/`invalidOptions` are
  unchanged. **Behavior change:** callers matching on `notFound` for these failure modes must
  now match `internalError`. New `DidResolutionResult.InternalError(did, reason)` factory in
  `NetDid.Core`. Vocabulary note: error codes remain the legacy DID Spec Registries strings
  used across the library and the reference-resolver ecosystem; the current W3C DID Resolution
  draft's RFC 9457 error-object model (type `https://www.w3.org/ns/did#INTERNAL_ERROR`, empty
  document metadata on failure) is a library-wide migration tracked in #123. Hardening from the
  adversarial + review rounds: the never-throw resolution contract holds under any logging
  provider (including always-throwing ones) and a throwing `IEthereumRpcClientFactory`; the
  resolution deadline now binds the returned task via the observed-wait mechanism, so an
  injected RPC client that ignores cancellation cannot hang resolution (`ResolutionDeadline` is
  internal-settable for tests); and node-authored JSON-RPC error text is bounded at the source
  before it reaches logs.

### Security

- **Verification-method `controller` type-confusion — identity forgery (issue #121).** A
  verification method's `controller` is authorization-relevant, and W3C DID Core §5.2 makes it
  **required**: it MUST be a single string and does **not** default to — and cannot be inferred
  as — the DID subject. The consumer previously (a) accepted a verification method with the
  `controller` **omitted**, and (b) silently discarded a present-but-non-string `controller`
  (e.g. an array). Both produced `default(Did)` (null `Value`), and a downstream consumer that
  treats an absent controller as self-controlled would then bind the attacker-held key to the
  document subject — a fail-open identity forgery (demonstrated end-to-end in `didcomm-dotnet`).
  `DidDocumentSerializer.Deserialize` now **rejects** (throws `JsonException`) a verification
  method — top-level or embedded in a relationship — whose `controller` is missing or is present
  but not a single string. Enforcement is **symmetric on production**: the public
  `Serialize`/`SerializeToUtf8` now throw `ArgumentException` rather than author a resolved
  document whose verification method omits `controller`, so NetDid can never publicly emit the
  very shape it rejects on consumption. Production snapshots the caller's document once —
  freezing every interface-typed collection so a hostile implementation (or concurrent mutation)
  cannot present one set of verification methods to the validator and another to the writer — and
  rejects reserved member names in `AdditionalProperties` (e.g. a raw `verificationMethod` array),
  closing both a validate-then-emit TOCTOU and an extension-property injection of a controllerless
  method. Consumption also **rejects duplicate JSON members**
  recursively, so a decoy `"controller":[attacker],"controller":self` can no longer smuggle an
  unvalidated value past the guard. Document-level `controller` (§5.1.2) closes the same shape class: values that
  are neither a string nor an array of strings previously collapsed to an empty list, and a
  non-string array element escaped as an unhandled `InvalidOperationException`; both now throw
  `JsonException`. A single string and a set of strings remain accepted at the document level,
  preserving the intentional §5.1.2 (DID Controller) / §5.2 (Verification Methods) asymmetry.
  For `did:webvh`, a state whose verification method omits `controller`, carries a malformed
  controller, or duplicates it now resolves as `invalidDidLog` rather than `notFound` or a
  self-controlled document. `did:peer:4`'s pre-contextualization template — whose verification
  methods legitimately omit `controller` because it is derived from the DID at resolution time —
  continues to work through method-internal tolerant read *and write* paths; the public
  consumption and production boundaries both require a controller. Reachable for any method that parses published JSON
  (e.g. `did:webvh`); not reachable for `did:key`/`did:peer`, whose documents are derived in code
  rather than parsed from untrusted JSON. **No public API change**: `VerificationMethod.Controller`
  remains `Did` (an earlier iteration of this fix proposed `Did?`; that was dropped to avoid a
  binary break — failing closed in the parser makes it unnecessary).

## [3.0.0] - 2026-07-28

**Upgrading from 2.3.0 requires no code changes.** The major version signals the scale of this
release — a new DID method (`did:ethr`, shipped as the new `NetDid.Method.Ethr` package) and the
`DataProofsDotnet` major crossing beneath `did:webvh` — not a break. Every change to the public API
that 2.x consumers actually compile against is additive (`VerificationMethod.AdditionalProperties`,
`DidResolutionResult.InvalidOptions`, `NetDidBuilder.AddDidEthr()`). The entries below marked
"Breaking" apply only to the `did:ethr` API, which had not previously shipped.

### Added

- **`did:ethr` on-chain write path — full CRUD** (issue #107). `DidEthrMethod` now advertises
  `Create | Resolve | Update | Deactivate | ServiceEndpoints`; the `OperationNotSupportedException`
  stubs are gone.
  - **`UpdateAsync`**: services (`AddServices`/`RemoveServices`), delegates
    (`AddDelegates`/`RevokeDelegates`), raw ERC-1056 attributes (**new**
    `AddAttributes`/`RemoveAttributes` with `DidEthrAttribute`) — including
    `did/pub/<alg>/<purpose>/<encoding>` entries that publish full key material — and
    `NewOwnerAddress`. Operations submit sequentially: revocations, additions, then the owner
    change **always last** (`changeOwner` strips the current key's authority over later
    operations). A pre-flight `identityOwner` check fails closed before anything is broadcast;
    failures report receipt-confirmed transactions separately from locally known hashes that
    may still be in flight;
    `DidUpdateResult` carries tx hashes in `Artifacts["transactions"]` and update-authority
    evidence (`AuthorizationChange`/`UpdateKeyChange` flip only on owner change,
    `Revealed`/`EffectiveUpdateKeys` are lowercase account addresses).
  - **`DeactivateAsync`**: `changeOwner(0x0)` through the same pipeline; `Success` reports the
    post-transaction chain state, not the submission.
  - **Meta-transactions**: `UseMetaTransaction` + new `Relayer` option — the controller key signs
    the ERC-1056 `0x19 0x00` operation payloads and a funded relayer pays gas, so the identity
    owner never needs ETH. Both deployed contract generations are supported:
    `EthereumNetworkConfig.LegacyNonce` now drives the nonce scheme, including the legacy
    (mainnet `0xdCa7EF03…`) quirk where attribute operations read `nonce[identity]` — verified
    against both verified contract sources and empirically against both real bytecodes.
  - **Transaction primitives**: internal RLP encoder and EIP-155 legacy (type-0) transaction
    construction (`v = 35 + 2·chainId + recid`), pinned byte-for-byte to published external
    vectors (the EIP-155 canonical example, Yellow Paper RLP vectors) — never to this repo's own
    decoder. ERC-1056 write calldata for all five mutations and their `…Signed` variants, with
    twelve of the thirteen selectors pinned to the public 4byte.directory signature database (`nonce(address)` is not catalogued there).
  - **`Erc1056Registry`** (public): creation bytecode of both registry generations vendored
    verbatim from the official MIT-licensed npm artifacts (`ethr-did-registry@1.3.0` and
    `@0.0.3`), keccak256-pinned by tests against digests from an independent implementation;
    `DeployAsync(rpc, deployerKey, chainId, legacy)` deploys to private/consortium chains
    through the same transaction pipeline, with the explicit chain ID cross-checked against
    the node before signing. Public networks keep using the `KnownNetworks` addresses.
  - **`IEthereumRpcClient`**: implemented `SendRawTransactionAsync`, `GetTransactionCountAsync`
    (pending tag), `GetGasPriceAsync`; added `GetTransactionReceiptAsync` (null while pending;
    receipts must echo the requested hash and a Byzantium `0x0`/`0x1` status) and
    `EstimateGasAsync` (null `to` = contract creation), with the same canonical-hex validation
    and response caps as the read surface. New `EthereumTransactionReceipt` record.
  - **Test infrastructure answering "how do we mock a blockchain":**
    `tests/NetDid.Method.Ethr.Emulator` (not shipped) — an in-memory ERC-1056 chain that
    strictly RLP-decodes raw transactions, recovers senders with real ecrecover, enforces
    chain id / account nonces / EIP-2 low-S, and executes the transcribed semantics of both
    contract generations (reverts mine a block and consume the nonce, like the EVM); and
    `tests/NetDid.Method.Ethr.IntegrationTests` — an env-gated (`NETDID_ETHR_INTEGRATION=1`;
    once opted in, a reachable Docker daemon is required — the suite fails rather than skips
    without one) Testcontainers suite running Anvil (Foundry v1.7.1, pinned) that deploys the real
    vendored bytecode and proves deployment, direct writes, meta-transactions (incl. replay
    rejection and the legacy-nonce divergence), and the full public-API lifecycle against real
    EVM execution. The default `dotnet test` run stays offline.
  - Sample rewritten around the emulator: every section now drives the public API — full CRUD,
    meta-transactions, registry deployment, historical replay, expiry vs revocation, owner
    rotation, fail-closed error handling — offline and deterministically.


- **`NetDid.Method.Ethr`** — Phase 1 implementation of the `did:ethr` DID method (adopted from
  PR #70 by @mirceanis; all cryptography consumed exclusively from `NetCrypto`).
  - **`DidEthrMethod`**: `Create` and `Resolve` (the write path landed later in this cycle — see the full-CRUD entry above).
  - **`EthereumAddress`**: Derives EIP-55 checksummed Ethereum addresses from compressed secp256k1 public keys using Keccak-256 (`NetCrypto.Keccak256`).
  - **`EthrIdentifier`**: Parses method-specific identifiers supporting named networks (`mainnet`, `sepolia`, `goerli`, `polygon`), hex chain IDs (`0x…`), plain 20-byte addresses, and full 33-byte compressed public keys.
  - **`AbiEncoder` / `AbiDecoder`**: Minimal Ethereum ABI codec for the two read-only ERC-1056 call signatures (`changed`, `identityOwner`) and all three event data layouts (`DIDOwnerChanged`, `DIDDelegateChanged`, `DIDAttributeChanged`).
  - **`Erc1056EventParser`**: Parses raw `eth_getLogs` entries into typed events by dispatching on Keccak-256 topic hashes.
  - **`EthrDocumentBuilder`**: Replays ERC-1056 event history (oldest-first) to construct a W3C DID Document including `#controller` + optional `#controllerKey` verification methods, delegate and attribute VMs (Secp256k1, Ed25519, X25519, Multikey), service entries, and dynamic `@context` assembly.
  - **`DefaultEthereumRpcClient`**: JSON-RPC 2.0 HTTP client over `HttpClient` (write methods implemented later in this cycle — see above).
  - Supports `VersionId` (resolve at a specific block number) and `VersionTime` (resolve at an ISO-8601 wall-clock time) resolution options.
  - Detects deactivation when the last `DIDOwnerChanged` event transfers ownership to `0x000…000`.
- **`NetDidBuilder.AddDidEthr(networks)`** — DI extension method in `NetDid.Extensions.DependencyInjection`.
- **`VerificationMethod.AdditionalProperties`** — Added `IReadOnlyDictionary<string, JsonElement>?` to `VerificationMethod` (in `NetDid.Core`) to support `publicKeyHex` for unknown key types per the did:ethr spec.
- New sample: `NetDid.Samples.DidEthr` — a full walkthrough of the `did:ethr` public API
  (issue #105). Runs **offline**: an in-memory ERC-1056 registry implementing the public
  `IEthereumRpcClient` replays a scripted on-chain history through the real resolver, so the
  sample joins the `net-did-verify` smoke-test gate instead of depending on a public testnet
  endpoint. Covers create (generated and existing keys), all four identifier forms, the
  `KnownNetworks` catalogue, full-history resolve, `?versionId` / `?versionTime` replay,
  delegate expiry and attribute revocation, `changeOwner`, deactivation, every resolution
  error code (`invalidDid` / `invalidOptions` / `notFound`), DID URL dereferencing
  (fragment, `serviceType`, `text/uri-list`), capability reporting, and DI registration.
  `dotnet run -- --live [rpcUrl]` (or `NETDID_ETHR_RPC_URL`) keeps the real-network path.

- **Dependency failure diagnostics are preserved, not discarded.** The library-owned exception
  carrier that protects transaction evidence previously replaced every non-exact dependency
  exception's message with a fixed string and re-typed it to its base class. That made the most
  common real failure — an `HttpClient` timeout, which arrives as a `TaskCanceledException`
  subclass — read as a generic "a dependency canceled" and stop matching
  `catch (TaskCanceledException)`. The carrier now preserves that type and surfaces the
  dependency's type and message, read through a guard, stripped of control characters (no log-line
  forgery) and length-bounded. The anti-forgery guarantees are unchanged: dependency text is
  diagnostic only and is never treated as transaction evidence.
- **`Erc1056Registry.DeployAsync` now requires an explicit `chainId`** and cross-checks it
  against the node's `eth_chainId`. Taking the chain id from the endpoint let a malicious node
  obtain a deployment transaction signed for a chain the caller did not choose, and forward it
  there — the same class of flaw the Update path already rejects.
- **`EthereumNetworkConfig.MaxGasPriceWei` / `MaxTransactionFeeWei`** — spend ceilings on the
  write path. The RPC endpoint is untrusted and its gas price becomes a fee the caller's key
  authorizes; bounding price and limit separately is insufficient because both are
  node-controlled, so the total fee (`gasPrice × gasLimit`) is bounded too. Defaults (5,000 gwei
  / 0.1 ETH) sit well above honest mainnet congestion.
- **`EthereumTransaction.CanonicalizeSignature`** — EIP-2 low-S normalization applied to whatever
  the `IRecoverableDigestSigner` returns, so HSM/KMS backends that do not normalize (PKCS#11
  `CKM_ECDSA`) work rather than being rejected.
- **Confirmed vs. in-flight transaction evidence on failure** —
  `Exception.Data[DidEthrMethod.LandedTransactionsKey]` carries hashes with observed receipts
  (including reverted transactions), while
  `Exception.Data[DidEthrMethod.InFlightTransactionsKey]` carries locally computed hashes that
  may have been broadcast but are not receipt-confirmed. Both sets survive send-response loss,
  receipt-poll failure, caller cancellation, the write deadline, operation-N failure, and
  post-batch failure, so callers can query uncertain transactions before retrying.
- Transaction lifecycle evidence is pipeline-owned rather than read from injectable RPC
  exception metadata; receipt hashes must match the locally computed submitted hash, confirmed
  hashes dominate duplicate in-flight candidates, registry deployment preserves ambiguous
  transaction hashes too, and the overall deadline now covers non-cooperative pre-flight and
  post-write RPC/signer awaits without mislabeling unrelated cancellation or allowing an
  already-completed task to start another transaction after cancellation. Public evidence is
  written only to fresh library-owned exceptions, so hostile/read-only dependency
  `Exception.Data` implementations cannot suppress it.

### Changed

- **`DataProofsDotnet.Core` 0.1.0-preview.1 → 1.1.1** (issue #110) — five releases, crossing a
  major, under the `did:webvh` Data Integrity verification path. No behaviour change was needed
  in net-did: the bump is source-compatible and the full suite passes with no assertion relaxed.
  Because a green suite only proves the new version verifies what the new version produced, the
  upgrade is guarded by a `did.jsonl` and `eddsa-jcs-2022` proof **captured from the pre-upgrade
  library** and committed as a fixture; it still verifies, so there is no wire-format drift for
  DIDs published by earlier releases or other implementations. Additional guards pin the three
  hazards this particular bump carried: 1.0.0 made `Base64Url.Decode` strict (padding,
  whitespace and standard-base64 alphabet now throw), so malformed `proofValue`s are asserted to
  surface as resolution errors rather than raw faults; 1.0.0 added proof-`type` dispatch and the
  `DataProofsDotnet.Legacy` LD-Signature suites, so a legacy-typed proof is asserted to remain
  **rejected** — the accepted cryptosuite set has not silently widened. net-did was never exposed
  to the `AngleSharp` advisory fixed in 1.1.1 (that reaches consumers via `DataProofsDotnet.Rdfc`
  → `dotNetRdf.Core`, which net-did does not reference), and the dependency tree still pulls
  neither package.



- **`NetCrypto` 1.3.0 → 1.4.0** — did:ethr transactions and meta-transaction payloads are signed
  through the new `IRecoverableDigestSigner` seam (crypto-dotnet#21, requested for this work):
  recoverable secp256k1 ECDSA over a caller-computed keccak digest, which the general-purpose
  `ISigner` cannot produce (it SHA-256-hashes internally and returns no recovery id). Keccak and
  EIP-155 `v`-encoding remain in net-did per NetCrypto's FR-12 boundary; any HSM/key-store signer
  implementing the interface works.
- **Breaking (unreleased did:ethr API)**: `DidEthrUpdateOptions.ControllerKey` and
  `DidEthrDeactivateOptions.ControllerKey` change type from `ISigner` to
  `IRecoverableDigestSigner` (`KeyPairSigner` implements both); both records gain `Relayer`;
  `DidEthrDelegate.Validity` is no longer `required` (defaults to 365 days; ignored for
  revocations). `DidEthrCreateOptions.ExistingKey` stays `ISigner` — Create only reads the
  public key.


- **`NetCrypto` 1.2.0 → 1.3.0** — consumes the new public `KeyTypeExtensions.ToUncompressed`
  (crypto-dotnet#19, requested for this work) for secp256k1 point decompression in Ethereum
  address derivation, eliminating did:ethr's last direct third-party crypto call
  (`NBitcoin.Secp256k1.ECPubKey`). All did:ethr cryptography now flows through `NetCrypto`.
- **`EthereumLogEntry.LogIndex` is now a required member** of the unreleased did:ethr API.
  Resolver replay requires the block-global index to establish deterministic authorization-event
  order within a block.
- **`EthrIdentifier.ChainId` now uses `KnownNetworks` as its named-chain source of truth** rather
  than a second four-network map, so all twelve built-in deployments resolve to their configured
  decimal chain IDs. The deprecated `goerli` alias retains its historical chain-ID conversion
  without being advertised as an active configuration.
- **Documentation refreshed for the shipped `did:ethr` scope** (issue #105). `README.md`,
  `NetDidPRD.md`, `AGENTS.md` / `CLAUDE.md`, and `CONTRIBUTING.md` described did:ethr as
  planned and/or claimed full CRUD. They now state the delivered scope (Create + Resolve,
  including historical resolution), record that `UpdateAsync` / `DeactivateAsync` throw
  `OperationNotSupportedException` while the on-chain write path is pending, and correct
  the project-structure trees and per-project test counts. `NetDidPRD.md` §8.8 now matches
  the shipped `IEthereumRpcClient` (`GetBlockTimestampAsync`; Phase-2 methods marked) and
  `EthereumNetworkConfig` (`LegacyNonce`, required `RegistryAddress`), and documents
  `IEthereumRpcClientFactory` and `KnownNetworks`.

### Fixed

- **did:ethr integration suite: Docker-gate behaviour and documentation now agree** (issue
  #112). The opt-in gate reads only `NETDID_ETHR_INTEGRATION` — Docker never participated in
  the skip decision, despite docs claiming "skipped unless … Docker is reachable". Resolved by
  making the code's behaviour the documented contract (fail loudly, not skip silently: opting
  in requests real-EVM coverage, and a green run must never hide a suite that did not execute).
  With the variable set and Docker unreachable, every gated test now fails with the same
  single actionable message (xUnit reports a collection-fixture failure once per test) —
  naming the variable, stating fail-not-skip, giving both remedies, and preserving
  Testcontainers' endpoint list — instead of raw `DockerUnavailableException` stack traces.
  The failure preserves Testcontainers' endpoint list and the inner-exception chain's
  per-endpoint reasons as text (a permission-denied socket is misconfiguration, not a stopped
  daemon). The default `dotnet test` run's offline behaviour is unchanged — all real-EVM tests
  skip without touching Docker — and the gate itself is now pinned by always-run tests that
  execute offline in the default run, driving the skip decision through an internal test-seam
  constructor so no test mutates process environment.

- **did:ethr write path no longer leaks unobserved task faults into the host** (issue #109).
  The `Task.WaitAsync(ct)` deadline-bounding added with the on-chain write path abandons — not
  cancels — a dependency task whose implementation ignores the token; if that orphan later
  faulted, nothing observed the exception and the task finalizer escalated it through
  `TaskScheduler.UnobservedTaskException`: background noise for hosts that hook the event
  (Application Insights, Sentry), a process kill under opt-in `ThrowUnobservedTaskExceptions`.
  All fifteen deadline-bounded RPC/signer awaits in `TransactionPipeline`, `DidEthrMethod`,
  and `Erc1056Registry` now go through an internal `WaitAsyncObserved` helper that, when
  cancellation actually abandons a still-pending dependency task, attaches a fault observer —
  one per task instance, registered with `ExecutionContext` flow suppressed so a hung task
  cannot pin the abandoning request's `AsyncLocal` graph (request state, `Activity` baggage,
  credentials). Completed tasks and non-cancelable waits take the bare `WaitAsync` fast path.
  Pending cancelable waits carry a short-lived, flow-suppressed cancellation monitor, but
  normally completing waits never touch the observer table or its lock; only actual
  abandonment can install the deduplicated source observer. The helper returns bare
  `WaitAsync`'s task unchanged, preserving task status, aggregate-exception shape,
  cancellation-token identity, and the already-completed-task race handling. The
  `LandedTransactionsKey` /
  `InFlightTransactionsKey` evidence contract are unchanged; a syntax-tree regression test
  recognizes invocations independently of whitespace/comment trivia, ignores comments and
  string literals, keeps bare `.WaitAsync(` call sites out of `NetDid.Method.Ethr`, and pins
  the per-file `WaitAsyncObserved` call-site inventory.

### Security

- **did:ethr resolution hardened against a hostile RPC node** (adversarial review of the
  adopted PR #70). The RPC endpoint is untrusted; every response byte is attacker-controlled.
  - **Bounded event-chain walk on every axis a node controls**: `DidEthrMethod` caps the
    `previousChange` traversal by block hops, total collected events, **aggregate retained
    bytes** (the count cap alone is byte-blind — a large-value attribute per hop could still
    exhaust the heap), and an **overall resolution deadline** spanning the walk and the
    post-walk per-block timestamp fan-out. A node fabricating an unbounded chain can no longer
    drive resolution into excessive `eth_getLogs` calls, unbounded memory, or multi-hour hangs.
  - **Resolver never throws**: the RPC → decode → build path is wrapped so malformed wire data
    (non-hex/overflowing fields, bad JSON shape, hostile-but-decodable events) maps to a
    `notFound` resolution error instead of escaping `ResolveAsync`; a non-hex identifier maps to
    `invalidDid`; caller cancellation still propagates.
  - **RPC client resource limits**: `DefaultEthereumRpcClient` enforces a 16 MiB response cap
    (by declared and actual streamed bytes) and an independent per-request timeout, and surfaces
    malformed/oversize responses as `EthereumInteractionException` at the trust boundary.
  - **Atomic, canonically ordered history blocks**: every log in an asserted `previousChange`
    block must parse and match the configured registry, requested identity, and requested block.
    Missing or malformed `logIndex`, duplicate indices, forward history links, malformed ABI
    offset/length words, and mixed valid/malformed blocks now fail closed instead of returning a
    partial authorization state. Logs explicitly marked removed/reorged are rejected; the
    execution API's optional `removed` member may be omitted but must be Boolean when present.
    The first event in each ordered block must point backward and every later event must point to
    that block.
  - **Canonical RPC and ABI boundaries**: public RPC methods normalize malformed result shapes to
    `EthereumInteractionException`; quantities, topics, data, the `changed(identity)` return word,
    address padding, fixed ABI words, and dynamic tails are validated without permissive
    truncation. Historical event-block timestamps must be non-decreasing: equal whole-second
    timestamps on ordered blocks are valid, while a decrease is rejected to prevent
    `versionTime` from constructing an impossible non-prefix state.
  - **Historical selectors fail closed**: `versionId` accepts only canonical unsigned decimal
    block numbers, `versionTime` accepts only normalized whole-second UTC values, and the selectors
    are mutually exclusive. Invalid options return `invalidOptions`—the DID Resolution
    specification's error code, not a DID Core 1.0 code—before any RPC access rather than silently
    resolving latest state.
  - **Generated did:ethr keys are deterministically disposed** after the public key is copied,
    minimizing the lifetime of generated private-key material.
  - A single untrusted RPC endpoint remains the trust anchor for resolution (it can still return
    a self-consistent but fabricated event history); these bounds constrain availability/DoS, not
    that inherent integrity property. Use a trusted endpoint.

## [2.3.0] - 2026-07-13

### Fixed

- **Preserve-mode did:webvh updates carry the previous document verbatim into the new signed
  entry** (#101). An `UpdateAsync` with `NewDocument == null` previously rebuilt the appended head
  from the reduced typed model, silently dropping signed nested document members the model does not
  surface (for example a member inside a `verificationMethod` object) before hashing and signing the
  reduced state. The preserved state is now re-emitted from its retained wire JSON, so signed nested
  members survive into the new head. A state-level provenance fingerprint falls back to modeled
  serialization for a deliberately changed document, so a genuine consumer edit still wins over stale
  wire bytes.
- **A mutable or dynamic `NewDocument` can no longer diverge the published log from the signed
  bytes** (#101). `UpdateCoreAsync` now deep-copies the caller's `DidWebVhUpdateOptions.NewDocument`
  exactly once at the trust boundary (one JSON-LD round-trip). Entry hashing, signing across the
  async boundary, the published `did.jsonl`, the `did.json` compatibility artifact, and
  `DidUpdateResult.DidDocument` all observe that single private snapshot, so a caller-supplied
  collection that returns different contents per enumeration cannot publish bytes that differ from
  what was hashed and signed (the same trust-boundary treatment already applied to parameter
  collections). Observable change: `DidUpdateResult.DidDocument` is now the private snapshot, not the
  caller's supplied instance.
- **Resolution enforces the SCID identity of every validated entry, not just the target** (#101).
  did:webvh v1.0 requires the SCID segment of `state.id` to be byte-for-byte identical to the DID's
  SCID and the first entry's `parameters.scid` "for every entry's `state.id`, not just the first,"
  independently of portability. `LogChainValidator` now checks this for the genesis and every
  subsequent entry it validates (only the host/path portion may change under portability), so a
  genuinely signed log whose intermediate or genesis entry claims a foreign SCID — or omits
  `state.id` — is rejected as `invalidDidLog`. Historical resolution still validates only the
  selected prefix, so a corrupt later tail does not revoke an already-established version.
  **Compatibility**: Update/Deactivate on an SCID-inconsistent (e.g. forged) log now throw
  `LogChainValidationException` during chain validation rather than the previous `ArgumentException`;
  both still reject the log.
- **did:webvh entries with invalid or unauthorized extra controller proofs are now rejected**
  (#101). `LogChainValidator` previously accepted an entry as soon as one proof verified from an
  active update key, silently skipping every other supplied proof; did:webvh v1.0 requires
  "Resolvers MUST reject an entry whose proof fails any check." Every supplied controller proof
  is now processed by DataProofsDotnet's `DataIntegrityProofPipeline` and authorized by a
  did:webvh resolver: the `verificationMethod`
  must be a `did:key` (DID==fragment anti-spoof) whose Ed25519 multibase appears verbatim in the
  active `updateKeys`, used for `proofPurpose` `assertionMethod`. One authorized signer still
  authorizes the entry — multiple valid authorized proofs remain supported and no threshold
  semantics were introduced. `proofPurpose` was previously never checked at all. **Compatibility**:
  NetDid's writer emits exactly one proof, and conforming single-proof logs validate unchanged; a
  multi-proof log carrying invalid or unauthorized extras is now rejected as `invalidDidLog` —
  intentional stricter conformance.
- **Schema-defined proof members are preserved and supported where their semantics are enforced**
  (#101). The
  did:webvh v1.0 log-entry schema requires the controller-proof members "at minimum" and leaves
  additional properties open. A present proof `id` must pass NetDid's conservative
  `System.Uri`-compatible absolute-URI check without surrounding whitespace; DID, URN, and HTTPS
  forms are accepted, but this is explicitly not full WHATWG valid-URL-string conformance. Duplicate
  proof ids are rejected so an unordered proof set cannot resolve a `previousProof` differently by
  array order. A `previousProof` chain is resolved (a dangling reference is rejected), and an
  `expires` at or before the entry's `versionTime` is treated as expired. Other extensions are
  preserved verbatim and remain signature-bound, but NetDid does not claim application semantics
  for every extension.
  Parsed proof-object JSON round-trips byte-for-byte when Update/Deactivate republish a fetched log;
  a single-object enclosing `proof` value is normalized to an array, which is also schema-valid and
  does not change the proof signature. Array-valued `domain` remains unsupported by the pinned
  DataProofsDotnet model and is an explicit upstream compatibility limitation.
  `DataIntegrityProofValue.Created` is now optional (`string?`).
- **Fetched entries are verified from their complete semantic JSON, not a reduced typed model**
  (#101). Private parser provenance retains nested `parameters` and `state` members that the public
  model does not surface. Entry hashes, controller proofs, and witness proofs all use that retained
  content with only the protocol-required `versionId` replacement or `proof` removal. This closes a
  reproduced post-sign nested-member injection that previously resolved and appeared in
  `IncludeLog`. Update/Deactivate preserve those members in prior fetched entries. A modeled
  fingerprint prevents stale provenance from overriding a public clone or in-place model mutation.
- **Duplicate JSON members, invalid UTF-8, and malformed content in a fetched log are rejected as `invalidDidLog`**
  (#101). Entries now parse with `AllowDuplicateProperties = false` (recursive), so a decoy
  duplicate `proof` — or any duplicate member — can no longer silently drop a supplied member
  (`System.Text.Json` keeps the last of a pair). JSON-access failures at the parse boundary,
  including a string carrying an unpaired surrogate that parses as a token but throws on decode,
  now map to `FormatException` → `invalidDidLog` instead of `notFound` (or, for Update/Deactivate,
  an unhandled exception). did.jsonl and witness files use strict UTF-8 decoding, so invalid bytes
  cannot normalize into a different signed string. The `proof` member parses as a single object or
  an array (schema `oneOf`).
- **Per-entry controller-proof verification work is explicitly bounded** (#101). Verifying each
  proof re-canonicalizes the entry, and `created` is attacker-chosen and part of the signed
  configuration, so one active key can mint arbitrarily many *distinct* valid proofs. The resolver
  therefore imposes an explicit, documented resource limit on controller proofs per entry
  (default 8); an entry beyond the limit is rejected as `invalidDidLog`. Direct callers configure
  it with the additive `DidWebVhMethod(client, logger, maxControllerProofsPerEntry)` constructor and
  DI callers with `AddDidWebVh(httpClientOptions, maxControllerProofsPerEntry)`. The existing
  signatures remain source- and binary-compatible. Values must be positive; raising the limit
  increases attacker-controlled canonicalization and signature work. This is a resource policy,
  not a conformance rule (real entries carry one proof).
- **Historical `IncludeLog` no longer exposes an unvalidated tail** (#101). Resolution by
  `versionId` or `versionTime` returns only the exact raw and parsed log prefix through the selected
  version. Latest resolution still returns the complete fetched log text. Once an earlier target
  has been selected and validated, a later cryptographically invalid or unauthorized entry does
  not appear in that target's artifacts.

### Security

- Fresh-key creation in `DidKeyMethod` (did:key) and `Numalgo0Handler` (did:peer:0) now disposes
  the generated NetCrypto `KeyPair` as soon as its public key has been copied out, deterministically
  zeroizing the private half instead of leaving it in process memory until garbage collection
  (#97, ND-E8 follow-up to NetCrypto 1.2.0's `KeyPair : IDisposable`). Created DIDs and documents
  are byte-identical, and `ExistingKey` paths (caller-owned `ISigner` custody) are unaffected. No
  behavior change for conforming `IKeyGenerator` implementations; an implementation that retains a
  reference to the `KeyPair` it returned will now observe it disposed after create — per NetCrypto's
  ownership contract the caller may dispose, so retaining generators must copy what they need
  before returning.

### Fixed

- **Continuous pre-rotation now retains complete key-change evidence** (#98).
  `DidUpdateResult.UpdateKeyChange` reports `Changed` or `Unchanged` from the known effective
  `updateKeys` sets even when the resulting did:webvh state has fresh non-empty commitments; it is
  no longer replaced with `Unknown`. The new additive `RevealedUpdateKeys`
  (`IReadOnlyList<string>?`) reports a read-only copy of the complete key set eligible to authorize
  the entry just appended: the prior effective keys when prior commitments did not govern that
  entry (including pre-rotation activation), or the current entry's explicit keys after every
  member has been validated against the prior commitments when pre-rotation did govern it.
  Eligibility does not assert that every listed key signed; one eligible update key can authorize
  the proof. `EffectiveUpdateKeys` retains its distinct, forward-looking semantics
  and remains `null` while active fresh commitments obscure the keys for the next entry. Consumers
  enforcing exclusive rotation or authorization postconditions must compare the applicable
  complete evidence set for equality, since membership checks accept unexpected extra keys.

## [2.2.0] - 2026-07-12

### Security

- **Breaking did:webvh v1.0 pre-rotation conformance fix** (#93). Pre-rotation is now activated
  solely by a non-empty prior effective `nextKeyHashes`, as required by v1.0. An entry governed by
  pre-rotation must explicitly carry non-empty `updateKeys` and an explicit `nextKeyHashes` array,
  every member of its complete current key set must match a prior commitment, and its proof must be
  signed by one of those current revealed keys. Ordinary entries remain authorized by the previous
  effective `updateKeys`; consequently, the entry that first activates pre-rotation is still signed
  by a prior key, while the entry that sets `nextKeyHashes: []` is still signed under pre-rotation
  and only its successor returns to ordinary authorization. Writer and resolver now enforce the same
  state machine, rejecting the old-key-signed chains NetDid previously emitted and accepted.
    - The removed pre-v1.0 `prerotation` wire parameter is no longer emitted and is rejected in v1.0
      logs. The redundant public `DidWebVhCreateOptions.EnablePreRotation` and
      `DidWebVhParameterUpdates.Prerotation` switches were removed; callers activate or deactivate the
      feature directly with non-empty or empty commitment arrays.
    - Deactivation while pre-rotation is active now emits explicit committed `updateKeys` and
      `nextKeyHashes: []`, and must be signed by the revealed committed key. Previously Deactivate
      emitted only `deactivated: true` and signed with the prior key, producing an invalid v1.0 entry.
      Resolving a deactivated DID now suppresses its DID Document, and resolving a valid prior version
      reports later verified deactivation in document metadata.
    - Key-rotation evidence remains fail-closed (`Unknown` / `null`) while the resulting state has
      non-empty commitments, because hashes do not reveal the next signer keys. An entry that ends
      pre-rotation can now report its effective `updateKeys`, which concretely authorize its successor.
    - Validation now rejects unsupported `method` versions, unknown log-entry/parameter properties,
      and every declared `updateKeys` value that is not a valid Ed25519 Multikey. The v1.0 `watchers`
      parameter is preserved through parsing, hashing, proof verification, creation, and updates so
      strict property validation does not reject a defined v1.0 field.

### Changed

- **Breaking did:webvh v1.0 hash-wire and genesis-flow conformance fix** (#95). SCIDs,
  `versionId` entry hashes, and pre-rotation `nextKeyHashes` commitments are now encoded as bare
  base58btc strings over complete SHA-256 multihashes (`0x12 0x20 <32-byte digest>`), as required
  by v1.0. Previously NetDid omitted the multihash digest-length byte and then added a multibase
  `z` prefix, producing values that were self-consistent only within NetDid and incompatible with
  conforming implementations.
    - Genesis creation and validation now derive the SCID and first entry hash independently:
      `versionId: "{SCID}"` is used for SCID generation, the substituted SCID is the predecessor for
      the genesis entry-hash calculation, and the published value is `1-<entryHash>`. Previously
      NetDid hashed `1-{SCID}`, published `1-<SCID>`, and incorrectly required both hashes to be equal.
    - Update and deactivation entry hashes now use the previous entry's full published `versionId`
      directly as the hash input's `versionId`. Previously NetDid prepended the new version number to
      that predecessor value; writer and validator shared the defect, masking another interop failure.
    - This intentionally changes every NetDid-generated did:webvh identifier, every entry
      `versionId`, and every key commitment. Logs emitted by earlier versions used a non-v1.0 wire
      format and are not accepted as v1.0 logs after upgrading; no production migration path is
      provided because did:webvh has not yet had a production deployment in this project.
    - Literal known-answer tests now pin the SCID, entry-hash, and key-commitment encodings and verify
      the 34-byte multihash structure, so writer/resolver self-consistency cannot mask this regression.

### Added

- **`DidUpdateResult` now exposes key-specific rotation evidence** (#91). New additive properties:
  `UpdateKeyChange` (`AuthorizationChangeStatus`, default `Unknown` — fail closed) reports whether the
  effective set of authorized update keys changed, compared order-insensitively before vs. after the
  update; unlike the coarse `AuthorizationChange`, a witness-config-only change does not trip it.
  `EffectiveUpdateKeys` (`IReadOnlyList<string>?`) carries a read-only copy of the keys authorized to
  sign the _next_ log entry (for did:webvh, the effective `updateKeys` of the new latest entry;
  multibase) — `null` means the method reports no evidence, empty means no keys are authorized (a
  frozen DID, explicitly permitted by did:webvh v1.0). A rotation consumer requires
  `UpdateKeyChange == Changed` and, for an exclusive rotation, `EffectiveUpdateKeys` set-equal to its
  intended post-rotation key set — membership checks alone would accept unexpected extra keys.
  `AuthorizationChange` semantics are unchanged.
    - The did:webvh driver **withholds the key evidence (fail closed: `Unknown` / `null`) while the
      resulting state keeps key pre-rotation active**: the parameter-level `nextKeyHashes` do not reveal
      the keys authorized to sign the next entry. An entry that ends pre-rotation with
      `nextKeyHashes: []` can report its effective `updateKeys` because those keys concretely authorize
      its successor (#93).
    - Update hardening: all caller-supplied parameter collections (`UpdateKeys`, `NextKeyHashes`, witness
      list) are snapshotted exactly once at the start of `UpdateAsync`, so pre-rotation validation, the
      change comparison, hashing/signing, the serialized `did.jsonl`, and the reported evidence always
      observe identical values — a mutable or dynamic `IReadOnlyList` can no longer present different
      contents to different stages of the operation (TOCTOU).

## [2.1.0] - 2026-07-11

### Security

- **did:webvh log validation now requires strictly increasing `versionTime` values** (#87).
  Every post-genesis entry must be later than its predecessor by parsed instant; equal and decreasing
  timestamps invalidate even a correctly hashed and signed chain. Resolve maps fetched violations and
  malformed/missing/non-string timestamp tokens to `invalidDidLog`, while Update and Deactivate reject
  non-monotonic caller-supplied logs through the shared validator. Exact authenticated timestamp tokens
  and fractional precision remain unchanged during hash/proof reconstruction. Historical resolution stops
  before later timestamps outside the requested time and exposes metadata only from the validated prefix,
  so a corrupt tail cannot inject an unvalidated `Updated` value. Writers advance future-dated inputs by
  one tick when necessary and fail cleanly if `DateTimeOffset.MaxValue` cannot be advanced.

- **Breaking security/spec alignment — did:webvh witness thresholds now count distinct verified ids** (#88).
  Genesis and every later witness-policy declaration are validated before taking effect. `{}` is the only
  disabling form; configured policies require a threshold from 1 through the number of distinct witnesses
  and a non-empty list of unique, NFC-canonical, bare Ed25519 `did:key` DIDs. Missing/partial fields,
  duplicates, malformed/unsupported keys, null entries, and zero or out-of-range thresholds fail closed;
  fetched malformed policies resolve as `invalidDidLog`, and Create/Update reject them with
  `ArgumentException`. Threshold evaluation counts each cryptographically verified configured signer once,
  regardless of duplicate proofs or historical weight values, while preserving the existing activation,
  replacement, lowering, and disabling transition rules.

    `WitnessEntry.Weight` remains available for source compatibility but is now semantically inert and is
    omitted from newly produced log entries. Parsed legacy `weight` members are retained only so immutable
    historical entries can be reconstructed for hash/proof verification. Legacy policies remain usable when
    `threshold <= count(distinct witness ids)`; weighted policies that relied on a threshold greater than the
    distinct-id count are invalid under did:webvh 1.0 and must migrate to a conforming witness set/history
    before upgrading.

- **did:webvh fetches are now time-bounded (default 30 s) instead of inheriting the 100 s `HttpClient` default** (#80).
  `WebVhHttpClientOptions` gains a `Timeout` knob (default 30 seconds; `Timeout.InfiniteTimeSpan` disables) that
  `DefaultWebVhHttpClient` enforces per fetch with a linked cancellation token covering the _total_ fetch — response
  headers and body read. Previously a host that completed the TCP/TLS handshake and then withheld headers pinned each
  resolution for the framework-default 100 seconds (a request-holding amplification vector for servers resolving
  attacker-influenced DIDs), and — worse than the issue described — a host that dripped the body slowly could hold the
  fetch open indefinitely, because under `HttpCompletionOption.ResponseHeadersRead` the `HttpClient.Timeout` stops
  applying once headers arrive. The per-fetch token closes both windows in both construction paths (bare
  `new HttpClient()` fallback and the DI-registered typed client, which already receives the registered options
  singleton). On both library-constructed clients `HttpClient.Timeout` is neutralized (`InfiniteTimeSpan`) so the
  knob turns in both directions: without this, `HttpClient.Timeout` enforces its 100 s default independently and a
  configured `Timeout` above 100 s would silently still cap at 100 s. A caller-injected `HttpClient` keeps its own
  `Timeout` as an independent cap. A timed-out fetch normalizes to a failed fetch (resolution reports `notFound`), preserving the #81
  contract: only genuine caller-token cancellation propagates as `OperationCanceledException`, including when URI
  security preflight would reject the request before dispatch. `Timeout` is validated at construction
  (`ArgumentOutOfRangeException` unless positive, within `CancelAfter`'s portable `Int32.MaxValue`-millisecond range,
  or `InfiniteTimeSpan`): zero would otherwise silently cancel every fetch, while negative or overly large values
  would throw from `CancelAfter` at fetch time — all flagged by adversarial review. Consumers needing different HTTP
  behavior can still inject their own configured `HttpClient`/`IWebVhHttpClient`.

- **Breaking security change — remediated all five `did:webvh` findings in GHSA-3vhp-h4rr-r254.**
  Create and Resolve now reject localhost names and loopback, private, link-local, unspecified, and
  other non-public IP literals at DID-to-URL mapping time. This intentionally removes prior support
  for DIDs anchored at `localhost` or private IP literals, and injecting a custom
  `IWebVhHttpClient` does not bypass the mapper-level rejection. Local integration tests should use
  a public-looking domain such as `example.com` with a fake `IWebVhHttpClient`; applications that
  require an internal test endpoint must keep the DID host public-looking and map it inside their
  custom client.
  Witness authorization now
  evaluates each transition against the correct policy: genesis and the first activation use the
  policy they declare, while an already-active policy governs the entry that lowers, replaces, or
  disables it. Invalid early proofs no longer consume a witness's vote, weights are bound to the
  exact cryptographically verified `did:key` signer instead of a `verificationMethod` prefix, and
  each signer is counted once. This prevents a compromised update key from disabling the witness
  second factor and prevents malformed proofs from suppressing valid witness approvals.
- **Hardened the default `did:webvh` resolver transport against SSRF and DNS rebinding.** Loopback,
  private, link-local, unspecified, special/transition, and other non-public IPv4/IPv6 destinations
  are rejected after IDNA/literal normalization and again after DNS resolution. Mixed public/private
  answers fail closed; the socket connects directly to the vetted address; redirects and proxies are
  disabled; and `AddDidWebVh()` installs the same secure handler. Caller-supplied custom HTTP clients
  remain responsible for equivalent destination and redirect policy.
- **Made `did:webvh` log timestamps deterministic and fully authenticity-preserving.** Hashed/signed
  `versionTime` and proof `created` values use invariant UTC Gregorian formatting, retain fractional
  precision without changing existing whole-second output, and preserve the exact parsed JSON token
  during hash/proof verification. Cross-culture parsing is invariant, fractional or lexical mirror
  rewrites invalidate the chain, fractional precision drives historical selection, malformed
  `versionTime` queries no longer silently fall back to the latest version, and fetched log entries
  with a non-UTC or otherwise invalid `versionTime` resolve as `invalidDidLog` rather than the
  misleading `notFound`. The default transport intentionally rejects NAT64 address ranges and
  disables forward proxies; NAT64-dependent IPv6-only or mandatory-egress-proxy deployments must
  supply a custom `IWebVhHttpClient` and explicitly own the resulting egress policy. Update and
  Deactivate do not perform network access and can still process caller-supplied legacy logs, but
  artifacts retaining a now-rejected private-host DID cannot be resolved by this version.
- **did:webvh resolution now binds the DID's self-certifying SCID to the genesis entry** (#82). Resolution previously
  anchored identity only on the latest entry's `state.id` — an attacker-controllable document field — and validated the
  genesis SCID for internal self-consistency only. It never compared the SCID embedded in the requested DID string
  (`did:webvh:<SCID>:<domain>`) against the genesis entry's actual SCID. An attacker able to serve `did.jsonl` at the
  victim's URL (subdomain/host takeover, malicious CDN, or on-path MITM) could therefore serve a self-consistent genesis
  signed by _their own_ key, with `state.id` set to the victim's literal DID, and the resolver would return the
  attacker's document with attacker keys as the authoritative resolution of the victim's unchanged DID. This defeated
  the self-certifying property that is did:webvh's entire security gain over did:web. `ResolveCoreAsync` now rejects
  (`invalidDidLog`) any log whose genesis SCID differs from the SCID in the requested DID, and the same binding is
  enforced on the write path (see below), so the writer cannot emit a log the resolver rejects on DID/SCID identity
  grounds (other resolution checks, e.g. witness thresholds, remain orthogonal). Discovered by an adversarial audit
  while fixing the Update/Deactivate binding below.

### Fixed

- **did:webvh resolution no longer swallows caller-initiated cancellation** (#81). `DidWebVhMethod.ResolveCoreAsync`
  wrapped the whole resolve in a broad `catch (Exception)` that converted a caller-cancelled `CancellationToken`'s
  `OperationCanceledException`/`TaskCanceledException` (surfaced through the HTTP fetch) into
  `DidResolutionResult.NotFound`, so a consumer that cancelled resolution could not distinguish "the DID doesn't
  exist" from "I cancelled". A `catch (OperationCanceledException) when (ct.IsCancellationRequested)` clause now
  rethrows genuine cooperative cancellation. The `when` filter deliberately preserves the existing normalization of
  an `HttpClient.Timeout`-driven `TaskCanceledException` (caller token not cancelled) to a `notFound` resolution
  failure — configurable timeouts are tracked separately in #80. The broad catches in `DidKeyMethod`/`DidPeerMethod`
  are untouched: those paths are CPU-bound and never observe the token, so no cancellation can reach them.

- **did:webvh Update/Deactivate now bind their inputs to the target DID** (#82). `DidWebVhMethod.UpdateCoreAsync`
  and `DeactivateCoreAsync` previously validated the caller-supplied `CurrentLogContent` chain and authorized the
  `SigningKey` against _that log's_ `updateKeys` without checking that the log actually belonged to the `did` being
  operated on, and Update accepted a `NewDocument` without checking `NewDocument.Id == did`. An "update of A" could
  therefore be driven entirely by B's log + B's key (returning a document claiming `Id = A`), and the driver could
  emit an appended log that its own resolver rejects (resolution enforces `state.id == did`) — publishing it would
  brick the identity. Both operations now reject, with `ArgumentException`, a log whose latest entry's `state.id`
  differs from `did`, a log whose **genesis SCID** differs from the SCID in `did` (the self-certification binding
  above, applied writer-side so an attacker-owned log cannot authorize an update of the victim DID merely by claiming
  its id), a log that is already deactivated, and (Update) a `NewDocument` whose `Id` differs from `did`. This makes
  the write path match the read path's invariants.

### Added

- **`DidUpdateResult.AuthorizationChange`** (#82) — a method-agnostic signal of whether an update changed the
  method's authorization material, typed as the new **`AuthorizationChangeStatus`** enum (`Unknown` / `Unchanged` /
  `Changed`). did:webvh keeps update authority (`updateKeys` and related parameters) in the log parameters rather
  than the DID Document, so a caller reading back `DidUpdateResult.DidDocument` could not otherwise tell a
  document-only edit apart from a (possibly smuggled) key rotation. The did:webvh driver reports `Changed` /
  `Unchanged` by comparing the effective `updateKeys` / `nextKeyHashes` / legacy `prerotation` / `witness` configuration
  before and after the update (`ttl` is excluded as a non-authority caching hint; witness ids are compared as a
  set because list order and legacy weights do not affect did:webvh 1.0 authorization). The default is **`Unknown` so absence
  of evidence fails closed** — a method that does not evaluate change evidence (including any third-party
  `IDidMethod`) leaves the value at `Unknown`, and a consumer enforcing a document-only postcondition must require
  `Unchanged` explicitly rather than treat "not reported" as "confirmed unchanged."

### Changed

- **Bumped `NetCrypto` `1.1.0` → `1.2.0`.** A backward-compatible refresh of the cryptography
  provider; net-did's own public API is unchanged. The full test suite — Core, did:key, did:peer,
  did:webvh (including Data Integrity), the DI extensions, and all W3C conformance assertions —
  passes against 1.2.0 with a clean Release build (no warnings). Consumers using `NetCrypto` types
  transitively pick up 1.2.0 automatically.

## [2.0.1] - 2026-06-14

### Changed

- **Bumped `NetCrypto` `1.0.0` → `1.1.0`.** A backward-compatible (additive + hardening) refresh of
  the cryptography provider; net-did's own public API is unchanged. NetCrypto 1.1.0 adds
  `IKeyStore.DeriveSharedSecretAsync` (HSM-friendly ECDH), a `Base64Url` codec, and unified AEAD
  size metadata, and tightens EC public-key validation (wrong-length NIST EC keys now throw a
  parameter-named `ArgumentException` rather than an opaque `CryptographicException`). Consumers
  using NetCrypto types transitively pick these up automatically. `DataProofsDotnet.Core`
  `0.1.0-preview.1` (pinned to NetCrypto `>= 1.0.0`) resolves cleanly to 1.1.0 — the full suite,
  including did:webvh Data Integrity and all 182 W3C conformance assertions, passes against it.

## [2.0.0] - 2026-06-13

The crypto/proof externalization refactor. net-did now carries **only DID-method logic** — every
cryptographic primitive comes from [**NetCrypto**](https://www.nuget.org/packages/NetCrypto) (#75),
and did:webvh Data Integrity proofs come from
[**DataProofsDotnet**](https://www.nuget.org/packages/DataProofsDotnet.Core) (#76). JCS
canonicalization is owned by **NetCid**. No crypto primitive, signer, key model, JWK converter,
JCS canonicalizer, or Data Integrity engine remains in net-did source.

### Changed (BREAKING)

- **did:webvh Data Integrity now uses the conformant `eddsa-jcs-2022` cryptosuite from
  DataProofsDotnet** (#76). net-did previously signed `JCS(document-only)` — a non-conformant
  input. did:webvh log/witness proofs are now created and verified via
  `DataProofsDotnet.DataIntegrity.EddsaJcs2022Cryptosuite`, which signs the spec-correct
  `hashData = SHA-256(JCS(proofConfig)) ‖ SHA-256(JCS(document))`. **This changes the signed
  bytes: did:webvh logs and witness proofs produced by net-did before 2.0.0 will not verify
  under 2.0.0, and vice-versa.** net-did regenerates proofs deterministically, so there are no
  shipped golden proof fixtures to migrate. The `eddsa-jcs-2022` cryptosuite identifier and the
  did:webvh log wire shape are unchanged (the proof carries the same `type`/`cryptosuite`/
  `verificationMethod`/`created`/`proofPurpose`/`proofValue` fields) — only the `proofValue`
  bytes change — so the did:webvh method version is **not** bumped. One consequence of the
  conformant algorithm: the `verificationMethod` is now part of the signed proof configuration,
  so it can no longer be altered (e.g. adding/removing the `#fragment`) after signing without
  re-signing.
- **`DidWebVhMethod` no longer takes an `ICryptoProvider`** (#76). Its constructor is now
  `DidWebVhMethod(IWebVhHttpClient httpClient, ILogger<DidWebVhMethod>? logger = null)` — the
  cryptosuite is self-contained. `services.AddNetDid(...).AddDidWebVh()` is unaffected.
- **Cryptographic primitives moved to NetCrypto** (#75): The crypto primitive, key-type,
  signer, keystore, JWK, and KDF surface that previously lived under `NetDid.Core` is now
  provided by NetCrypto. The affected public types **changed namespace** from
  `NetDid.Core` / `NetDid.Core.Crypto` / `NetDid.Core.KeyStore` / `NetDid.Core.Jwk` to
  **`NetCrypto`**: `ICryptoProvider`, `IBbsCryptoProvider`, `ISigner`, `IKeyGenerator`,
  `IKeyStore`, `DefaultCryptoProvider`, `DefaultBbsCryptoProvider`, `DefaultKeyGenerator`,
  `KeyType`, `KeyTypeExtensions`, `EcPointValidator`, `EcdsaSignatureFormat`, `KeyPair`,
  `KeyPairSigner`, `KeyStoreSigner`, `StoredKeyInfo`, `PublicKeyReference`, `InMemoryKeyStore`,
  `JwkConverter`, and `ConcatKdf`. Consumers must replace `using NetDid.Core.Crypto;` (and the
  `.KeyStore` / `.Jwk` / `.Crypto.Kdf` namespaces) with `using NetCrypto;`. The method,
  property, and enum-ordinal signatures are otherwise unchanged, so behavior is identical — the
  W3C conformance suite (`did:key` / `did:peer` vectors, multibase + JWK round-trips) is
  byte-for-byte green across the swap.
- **`KeyTypeExtensions.ToKeyType(ulong)` renamed to `FromMulticodec(ulong)`** (#75): clearer
  name for "map a multicodec code to a `KeyType`". Call sites updated.
- **`AddNetDid(...)` now registers crypto services via `NetCrypto.AddNetCrypto()`** (#75):
  the DI container resolves `ICryptoProvider`, `IBbsCryptoProvider`, and `IKeyGenerator` from
  NetCrypto (still `TryAddSingleton`, `IKeyStore` still not auto-registered — unchanged
  behavior). The BBS-absent path now surfaces as `NetCrypto.BbsUnavailableException`
  (a `CryptographicException`) rather than `PlatformNotSupportedException`.

### Removed

- **In-repo crypto sources** (#75): deleted the `NetDid.Core/Crypto/` primitive cluster
  (`DefaultCryptoProvider`, `KeyType`, `KeyTypeExtensions`, `EcPointValidator`,
  `EcdsaSignatureFormat`, `KeyPair`, `KeyPairSigner`, `KeyStoreSigner`, `DefaultKeyGenerator`,
  `StoredKeyInfo`, `PublicKeyReference`, `DefaultBbsCryptoProvider`, `Native/ZkryptiumNative`,
  `Kdf/ConcatKdf`), the `I*` crypto interfaces, `KeyStore/InMemoryKeyStore`, and
  `Jwk/JwkConverter`.
- **Self-hosted zkryptium native FFI** (#75): removed the `native/zkryptium-ffi/` Rust crate,
  the bundled `runtimes/**` BBS dylib, the `runtimes` pack directive, and
  `<AllowUnsafeBlocks>` from `NetDid.Core.csproj`. The BBS native payload now flows
  transitively from the NetCrypto NuGet package (all 5 RIDs).
- **In-repo Data Integrity engine and JCS canonicalizer** (#76): deleted
  `NetDid.Core/Crypto/DataIntegrity/` (`DataIntegrityProofEngine`, the net-did `DataIntegrityProof`
  model) and `NetDid.Core/Crypto/Jcs/JsonCanonicalization`. did:webvh proofs come from
  DataProofsDotnet; SCID/entryHash JCS canonicalization comes from `NetCid.JcsCanonicalizer`. The
  security-critical `did:key` proof-signer parser (the DID==fragment anti-spoof check, with no
  upstream home) was relocated into an internal `NetDid.Method.WebVh` helper. `NetDid.Core` no
  longer contains a `Crypto/` directory.

### Dependencies

- Added `NetCrypto` `1.0.0` (#75) and `DataProofsDotnet.Core` `0.1.0-preview.1` (#76, referenced
  by `NetDid.Method.WebVh`). Bumped `NetCid` `1.5.0` → `1.6.0`. Dropped the direct
  `NSec.Cryptography`, `NBitcoin.Secp256k1`, and `Nethermind.Crypto.Bls` references — they are
  now transitive via NetCrypto. `Microsoft.IdentityModel.Tokens` is retained
  (`VerificationMethod.PublicKeyJwk` + JWK round-trips).

> **Preview dependency (conscious call).** `NetDid.Method.WebVh` `2.0.0` takes a **transitive
> dependency on `DataProofsDotnet.Core 0.1.0-preview.1`**, a prerelease package. Consumers that
> otherwise pin only stable packages will pull in this preview when they use `did:webvh`. The
> contract net-did relies on (`EddsaJcs2022Cryptosuite` / `DataIntegrityProof` /
> `PublicKeyMaterial` / `ProofVerificationResult`) is API-frozen, so the risk is the release
> channel, not the surface. net-did will move to the stable `DataProofsDotnet.Core 1.0.0` (and
> publish a corresponding net-did patch) as soon as it ships. `did:key` and `did:peer` have no
> preview dependencies. If a fully-stable dependency tree is required before adopting `did:webvh`,
> pin `NetDid.Method.WebVh` to the `1.x` line until then.

## [1.3.1] - 2026-06-03

### Added

- **Verification-relationship authorization primitive** (#71): New `IVerificationRelationshipResolver` (in `NetDid.Core.Resolution`) answers the W3C DID Core §5.3 question "does the controller's DID document authorize this verification method for this relationship?" Replaces the `bareDid(verificationMethod) == controller` string heuristic, which is sound only for `did:key` and breaks on cross-DID references and per-purpose key separation (hot key under `capabilityInvocation`, cold key under `capabilityDelegation`). Returns a tri-state `VerificationRelationshipAuthorizationResult` (`Authorized` / `NotAuthorized` / `ControllerNotResolvable`) so verifiers can fail closed while still surfacing the underlying resolution error code. Registered as a singleton by `services.AddNetDid(...)`; unblocks `zcap-dotnet#65` controller-authorization soundness for non-`did:key` methods. The relationship-list selector formerly private to `DefaultDidUrlDereferencer` is promoted to `DidDocument.GetRelationshipEntries(VerificationRelationship)` for reuse. Full rationale in PRD §10.5.

- **`DidWebVhArtifacts` constants for artifact dictionary keys** (#37 follow-up): New `public static class NetDid.Method.WebVh.DidWebVhArtifacts` exposes `DidJsonl`, `DidJson`, `DidWitnessJson`, and `LogEntries` as `public const string`. Internal Create/Update/Deactivate/Resolve sites and the test suite now bind to these symbols instead of duplicating the string literals (`"did.jsonl"`, etc.), so a typo in an external consumer like `net-wallet-mcp`'s `wallet.export_did_log` is a compile error instead of a runtime `KeyNotFoundException`. The string values themselves are unchanged; existing consumers that still pass the literal continue to work.

- **Expose the parsed did:webvh log on `DidResolutionResult`** (#37): `DidResolutionOptions` gains `IncludeLog` (default `false`); when set, `DidWebVhMethod.ResolveCoreAsync` surfaces the log that it already fetches, parses, and validates internally via a new `DidResolutionResult.Artifacts` dictionary — `Artifacts["did.jsonl"]` (UTF-8 `string`, matching the `did.jsonl` artifact already emitted by `CreateAsync` / `UpdateAsync` / `DeactivateAsync`) and `Artifacts["log.entries"]` (`IReadOnlyList<LogEntry>`, the parsed chain). Unblocks `net-wallet-mcp`'s `wallet.export_did_log` (FR-006, P7) without adding a separate `GetLogAsync` round-trip. Methods without history (`did:key`, `did:peer`) ignore the flag and leave `Artifacts` null; callers can branch on the new `DidMethodCapabilities.History` flag (declared by `did:webvh`, not by `did:key` / `did:peer`). `GetCacheDiscriminator()` now mixes in `IncludeLog` so a no-log cached result cannot shadow a fresh request that wants the log. The `Artifacts` value is `IReadOnlyDictionary<string, object>?`, matching the existing pattern on `DidCreateResult` / `DidUpdateResult` / `DidDeactivateResult`.

### Changed

- **Defensive read-only container for the parsed log chain** (#37 follow-up): `LogEntrySerializer.ParseJsonLines` now returns the result via `List<LogEntry>.AsReadOnly()` (`System.Collections.ObjectModel.ReadOnlyCollection<LogEntry>`) instead of handing out the concrete backing `List<LogEntry>` typed as `IReadOnlyList<LogEntry>`. Consumers that receive `Artifacts[DidWebVhArtifacts.LogEntries]` can no longer downcast to `List<LogEntry>` and `Add`/`Remove`/`Clear` the container — the `LogEntry` records were already immutable from the original PR, so the chain is now fully tamper-proof at both element and container level. Internal callers (`new List<LogEntry>(entries) { newEntry }` in Update/Deactivate, indexing in `ResolveCoreAsync`, `ValidateAllWitnesses(IReadOnlyList<LogEntry>)`) are source-compatible since `ReadOnlyCollection<T>` satisfies every signature the previous `List<T>` did.

- **`LogEntry` is now an immutable record** (#37): `NetDid.Method.WebVh.Model.LogEntry` was a `sealed class` with `set`-accessible `VersionId` and `Proof`; both internal flows (post-hash version-id assignment, post-sign proof attachment, validator save-mutate-restore) and one path in `LogChainValidator` mutated entries in place. It is now a `sealed record` whose `VersionId` and `Proof` are `init`-only; all internal mutation sites were refactored to `with` expressions. Two consequences for callers: (1) entries handed out via the new `IncludeLog` surface cannot be tampered with after resolution, and (2) `LogEntry` now uses structural equality — which is a behavior change for anyone who was comparing entries by reference. Internal grep showed no such comparisons; external code that wraps `LogEntry` should review.

- **NuGet dependency refresh**: Updated all centrally managed package versions to the latest stable releases on nuget.org. Crypto: `NSec.Cryptography` 24.4.0 → 26.4.0, `NBitcoin.Secp256k1` 3.1.5 → 4.0.0. Microsoft.Extensions.\* (`Caching.Memory`, `Logging.Abstractions`, `DependencyInjection`, `DependencyInjection.Abstractions`, `Http`) moved off the 10.0.0-preview channel onto stable `10.0.8`. `Microsoft.IdentityModel.Tokens` 8.3.0 → 8.19.1, `Microsoft.SourceLink.GitHub` 8.0.0 → 10.0.300. Testing: `Microsoft.NET.Test.Sdk` 17.12.0 → 18.6.0, `xunit.runner.visualstudio` 2.8.2 → 3.1.5 (still compatible with xunit v2), `coverlet.collector` 6.0.3 → 10.0.1. `FluentAssertions` intentionally held at 7.0.0 — v8 introduced a paid commercial license (Xceed) that is unsuitable for this open-source library. `Nethermind.Crypto.Bls`, `NetCid`, `xunit`, and `NSubstitute` were already on the latest stable versions and were not changed. All 775 tests across the 6 test projects pass on the new dependency set with no build warnings.

## [1.3.0] - 2026-05-22

### Security

- **Invalid-curve attack defense at the JWK boundary** (#63): `JwkConverter.ExtractPublicKey` now validates that the `(x, y)` coordinates of any `"EC"` JWK actually lie on the stated curve before returning. Without this check, a malicious peer could send a JWK whose coordinates do not satisfy `y² ≡ x³ + a·x + b (mod p)` and trick a downstream `DeriveSharedSecret` call into the invalid-curve attack (Antipa et al., PKC 2003; Jager–Schwenk–Somorovsky 2015 for the JOSE variant), recovering the victim's static private key bit-by-bit. RFC 7518 §6.2.2 mandates this check for JWE/JWS implementations. The new `NetDid.Core.Crypto.EcPointValidator.EnsureOnCurve(KeyType, x, y)` helper centralizes the validation logic — three BigInteger operations using the standard NIST curve parameters (`a = p − 3`) for P-256/P-384/P-521 and (`a = 0, b = 7, p = 2^256 − 2^32 − 977`) for secp256k1. The check is also wired into `DefaultCryptoProvider.ImportEcPublicKey` (uncompressed-point branch) and `DefaultCryptoProvider.DecompressEcPoint` (defense-in-depth — guards against a math bug in modular sqrt producing an off-curve point). Negative test coverage: off-curve points, point-at-infinity `(0, 0)`, and out-of-range `x = p` all throw `CryptographicException` from `ExtractPublicKey` for every NIST curve and secp256k1.

### Added

- **Concat KDF (RFC 7518 §4.6 / NIST SP 800-56A §5.8.1)** (#64): Added `NetDid.Core.Crypto.Kdf.ConcatKdf.DeriveKey(sharedSecret, algorithmId, partyUInfo, partyVInfo, suppPubInfo, suppPrivInfo, keyDataLen)` — the canonical NIST-spec-blessed KDF used by JOSE ECDH-ES (RFC 7518 §4.6) and ECDH-1PU (draft-madden-jose-ecdh-1pu §2). Combined with `ICryptoProvider.DeriveSharedSecret`, this completes the "compute the agreed content encryption key for a DID-secured channel" toolkit so consumers don't have to re-implement the subtle OtherInfo length-prefixing rules. Implementation handles counter mode (any `keyDataLen > 32` exercises it), non-block-aligned output truncation, empty `apu`/`apv`, and arbitrary `suppPubInfo` pass-through (for the ECDH-1PU AEAD tag binding). Validated against the RFC 7518 Appendix C worked example (note: the RFC's byte-list quote at position 15 is a known typo; we assert the cryptographically correct value, matching every other JOSE library).
- **IEEE P1363 ECDSA signature format** (#62): NIST-curve ECDSA signatures (P-256, P-384, P-521) can now be produced and verified in either ASN.1 DER (the back-compat default, expected by X.509 / CMS / generic DID proofs) or IEEE P1363 fixed-width R‖S concatenation (required by JOSE/JWS RFC 7515 §3.4, JWE, COSE, and WebAuthn). New `EcdsaSignatureFormat` enum (`Der = 0`, `IeeeP1363 = 1`) and additive `Sign(KeyType, priv, data, format)` / `Verify(KeyType, pub, data, sig, format)` overloads on `ICryptoProvider`. The existing 3-arg/4-arg overloads continue to default to DER, so no existing consumer breaks. Mismatched-format verify returns `false` rather than throwing, matching the JOSE convention for malformed signatures. P1363 signatures are exactly 64 (P-256), 96 (P-384), or 132 (P-521) bytes — fixed and not subject to ASN.1 length encoding. EdDSA / BLS keys ignore the format parameter; secp256k1's 64-byte compact output already matches P1363.
- **P-521 (secp521r1) support** (#61): Added `KeyType.P521` as a first-class key type across the full crypto surface: key generation/restore (`DefaultKeyGenerator`), ECDSA sign/verify with SHA-512 (JOSE alg `ES512`), ECDH dispatch in `DeriveSharedSecret`, JWK conversion (`crv: "P-521"` per RFC 7518 §6.2.1.1), JWK extraction, compressed SEC1 point decompression (66-byte X coord), and the W3C multikey multicodec mapping (`0x1202`). Both `DidKeyMethod` and `DidPeerMethod` now declare P-521 in `SupportedKeyTypes`, so `did:key:zP521…` can be created and resolved end-to-end. P-521 uses the same `a = p − 3`, `p ≡ 3 mod 4` curve-arithmetic path as P-256/P-384 — no new BigInteger paths needed. Validated by sign/verify round-trip, restored-key round-trip, JWK round-trip, ECDH key agreement (66-byte raw Z), and did:key create-resolve round-trip.
- **Raw ECDH key agreement** (#60): New `ICryptoProvider.DeriveSharedSecret(KeyType, privateKey, publicKey)` method returns the unprocessed shared secret "Z" for X25519, P-256, P-384, and P-521, with no KDF, no truncation, and no normalization applied. The 32-byte (X25519, P-256), 48-byte (P-384), or 66-byte (P-521) output is the canonical input to JOSE ECDH-ES Concat KDF (RFC 7518 §4.6), ECDH-1PU `Z = Ze ‖ Zs`, and other protocol-specific derivation flows. The existing `KeyAgreement(privateKey, publicKey)` method retains its X25519+HKDF-SHA256 behavior for back-compat. NIST P-curve agreement uses the cross-platform `ECDiffieHellman.DeriveRawSecretAgreement` API; X25519 uses NSec's `SharedSecretBlobFormat.RawSharedSecret` export. Non-ECDH key types (Ed25519, secp256k1, BLS12-381) throw `ArgumentException`. Validated against the RFC 7748 §6.1 X25519 and RFC 5903 §8.1/§8.2 P-256/P-384 ECDH known-answer test vectors.

## [1.2.0] - 2026-05-21

### Security

- **did:webvh HTTP fetches lack explicit resource limits** (#51): `DefaultWebVhHttpClient` previously called `HttpClient.GetAsync` and then `ReadAsByteArrayAsync` for both `did.jsonl` and `did-witness.json`, with no size limit, no streaming, and no `ResponseHeadersRead`. A hostile did:webvh host could push an unbounded body into the resolver's memory. The default client now accepts a `WebVhHttpClientOptions` with `MaxDidLogBytes` (default 5 MiB) and `MaxWitnessFileBytes` (default 1 MiB), uses `HttpCompletionOption.ResponseHeadersRead`, rejects responses whose declared `Content-Length` exceeds the limit, and aborts streaming reads once the bounded buffer is exceeded.

### Documentation

- **W3C conformance report scope clarified** (#48): The generated `w3c-conformance-report.md` now opens with a "Scope and limitations" section that distinguishes local DID Core 1.0 coverage from official method conformance certification, and links to the per-method test classes that cover the recent audit findings (`LogChainValidatorAuthorizationTests` for #50, `Issue49_*` for #49, `DefaultWebVhHttpClientTests` for #51, `Issue52_*` for #52). The audit findings themselves were addressed by PRs #54, #55, #56, #57, and this PR.

### Security

- **Native Rust FFI dependency cleanup** (#47): Upgraded `zkryptium` 0.2.2 → 0.6.1 in `native/zkryptium-ffi`, which prunes the cargo-license / clap / dotenv / ansi_term / atty / proc-macro-error transitives that triggered RustSec maintenance and unsoundness warnings (RUSTSEC-2021-0139, 2024-0375, 2021-0141, 2024-0370, 2021-0145). Crate dependency count fell from 103 → 51. Only RUSTSEC-2026-0097 (`rand 0.8.5`) remains; its unsoundness requires "a custom logger using `rand::rng()`", which is not reachable from the FFI shim or `zkryptium`. Added a `cargo audit` job to CI under `native/zkryptium-ffi` that ignores only that one advisory; any other warning now fails the build. Reachability analysis documented in `native/zkryptium-ffi/README.md`.

- **did:webvh URL mapping accepts unsafe host/path encodings** (#49): `DidUrlMapper.MapToLogUrl` / `MapToWitnessUrl` previously percent-decoded the domain chunk with `Uri.UnescapeDataString` and string-interpolated it into an HTTPS URL via `new Uri($"https://{host}/...")`. A crafted DID could therefore smuggle `%40` (`@`, userinfo/host pivot — e.g. `trusted.example%40evil.example` fetches `evil.example`), `%2F` / `%5C` (path injection), control characters, or path-traversal segments (`..`, `%2E%2E`) through resolution. The mapper now validates the decoded authority (no `@`, `/`, `\`, `?`, `#`, control chars; `Uri.CheckHostName` must succeed; port in [1, 65535]), validates each path segment (rejects `.`, `..`, encoded equivalents, and separator characters), and builds the URI with `UriBuilder` instead of string interpolation. `DidWebVhMethod.CreateAsync` applies the same validation, so unsafe `Domain`/`Path` inputs are rejected before any artifact is produced.
- **did:peer numalgo 2 accepts malformed key segments** (#52): `Numalgo2Handler.DecodeKeySegment` previously copied each `V`/`A`/`E`/`I`/`D` segment tail directly into `VerificationMethod.PublicKeyMultibase` with no decoding or validation, so a hostile `did:peer:2.V<garbage>` resolved into a DID Document containing impossible key material (invalid base58, unknown multicodec, wrong key length, off-curve EC point). Numalgo 2 now applies the same validation as `did:key` and numalgo 0 — decode multibase, decode multicodec, map to `KeyType`, length-check, and `IsValidEcPoint` — returning `invalidDid` on any failure.

### Security

- **did:webvh proof authorization bypass** (#50): `LogChainValidator.ValidateProof` previously authorized proofs using `proof.VerificationMethod.Contains(authorizedKey)` (substring match) while verifying signatures against the key extracted from the DID part only. An attacker could craft `verificationMethod = did:key:<attacker>#<authorized>`, sign with their own key, and have the proof accepted as authorized — allowing unauthorized log updates or deactivation. Authorization now requires exact equality between the signer's multibase key and an entry in `updateKeys`. A new `DataIntegrityProofEngine.ExtractDidKeyMultibase` helper parses `did:key` verification methods and rejects DID/fragment mismatches, path segments, and query strings before authorization is considered.

### Added

- **Method discovery surface on `IDidMethod`** (#36): Three additive, non-breaking properties let wallets and tooling introspect a registered method without constructing options:
    - `SupportedKeyTypes : IReadOnlyList<KeyType>` — the `KeyType` values the method accepts as input keys (`did:key` and `did:peer` declare every enum member; `did:webvh` declares `[Ed25519]`).
    - `SupportsRecovery : bool` — whether the method exposes a recovery surface. Defaults to `false`; concrete recovery API per category lands with ND-E9 (#44).
    - `RecoveryMaterialSpec : RecoveryMaterialSpec?` — `(Kind, SchemaVersion, Encoding)` introspection shape; non-null iff `SupportsRecovery == true`.
- **`NetDid.Core.Recovery.RecoveryMaterialSpec`**: New record describing the envelope shape of recovery material a method emits at bootstrap and consumes during recovery.
- **`DidManager` registration invariant** (#36): Construction now fails fast with `InvalidOperationException` when any registered method declares `SupportsRecovery=true` without a non-null `RecoveryMaterialSpec`.
- **Vulnerability and conformance audit report**: Added `tasks/vulnerability-conformance-audit-20260521.md` with NuGet, RustSec, full test-suite, W3C conformance, and manual security/conformance review results.

### Changed

- **`DidMethodBase.SupportedKeyTypes`** is **abstract** — every driver inheriting from `DidMethodBase` must declare its accepted set. The `IDidMethod` interface itself still defaults to an empty list via a default interface implementation, so out-of-tree implementers that bypass the base class are not broken.

## [1.1.2] - 2026-03-19

### Fixed

- **did:webvh artifact type mismatch** (#33): `DidWebVhMethod.CreateAsync`, `UpdateAsync`, and `DeactivateAsync` now return artifact values as `string` instead of `byte[]`. Consumers using `as string` or `(string)` casts on `Artifacts["did.jsonl"]` and `Artifacts["did.json"]` now receive the expected text content instead of `null`.

## [1.1.1] - 2026-03-15

### Fixed

- **Service dereferencing: unsupported Accept** (#29): Unsupported `Accept` media types (e.g. `text/plain`) now return `representationNotSupported` instead of incorrectly returning a DID Document. Only `application/did+ld+json`, `application/did+json`, and `text/uri-list` are accepted.
- **Service dereferencing: ID normalization** (#29): Service ID matching now normalizes relative and absolute URIs before comparison. A service with `id: "#svc"` correctly matches a query `?service=did:example:123%23svc`, and vice versa.
- **Service dereferencing: serviceType URI list** (#29): `?serviceType=<type>` with `Accept: text/uri-list` now returns URLs from all matching services, not just the first one.
- **Service dereferencing: fragment guard** (#29): `ConstructServiceUrl` no longer appends a DID URL fragment when the service endpoint URI already contains its own fragment.

## [1.1.0] - 2026-03-15

### Added

- **`IDidManager`** + **`DidManager`**: Unified DID lifecycle manager that routes Create, Resolve, Update, and Deactivate operations across registered methods. Inspired by Veramo's `IDIDManager` pattern.
- **`DidDocumentBuilder`**: Fluent API for constructing `DidDocument` instances with auto-set controller, verification methods, relationships, and services. Includes `VerificationMethodBuilder` and `ServiceBuilder`.
- **`NetDid.Extensions.DependencyInjection`**: Microsoft DI integration package with `services.AddNetDid(builder => {...})` composition pattern. Supports `AddDidKey()`, `AddDidPeer()`, `AddDidWebVh()`, and `AddCaching()`.
- **Logging support**: Optional `ILogger<T>` integration in `CompositeDidResolver`, `CachingDidResolver`, and `DidWebVhMethod` via `Microsoft.Extensions.Logging.Abstractions`.
- **Witness artifact production** (#17): `DidWebVhCreateOptions`, `DidWebVhUpdateOptions`, and `DidWebVhDeactivateOptions` now accept `WitnessProofs` to emit `did-witness.json` artifacts during CRUD operations. Includes `WitnessValidator.SerializeWitnessFile` and `MergeWitnessProofs` for round-trip serialization and incremental merging.
- **`serviceType` query parameter** (#29): `DefaultDidUrlDereferencer` supports `?serviceType=<type>` to filter services by type per W3C §7.2.
- **`VerificationRelationship` dereferencing option** (#29): `DidUrlDereferencingOptions.VerificationRelationship` restricts fragment dereferencing to a specific relationship array (e.g., `authentication`, `assertionMethod`).

### Changed

- **`IDidManager.CreateAsync`**: Method is now inferred from the options type via `DidCreateOptions.MethodName` instead of a separate `string method` parameter. Callers write `manager.CreateAsync(new DidKeyCreateOptions { ... })` instead of `manager.CreateAsync("key", new DidKeyCreateOptions { ... })`.
- **Samples split into per-method projects**: `NetDid.Samples.DidKey`, `NetDid.Samples.DidPeer`, `NetDid.Samples.DidWebVh`, and `NetDid.Samples.DependencyInjection` replace the monolithic `NetDid.Samples` project.

### Fixed

- **Invalid DID misclassification** (#26): `DidManager` and `CompositeDidResolver` now return `invalidDid` for syntactically invalid DIDs instead of incorrectly returning `methodNotSupported`. Validation via `DidParser.IsValid` runs before method extraction.
- **Service dereferencing algorithm** (#29): `DefaultDidUrlDereferencer` now returns a DID Document wrapper for service queries when `Accept` is a DID document content type (previously returned the raw `Service` object). Unsupported `Accept` values return `representationNotSupported`. Service ID matching normalizes relative and absolute URIs before comparison (e.g. `#svc` matches `did:example:123#svc`). Endpoint sets (`ServiceEndpointValue.IsSet`) are handled for `text/uri-list` responses. URL construction uses `System.Uri` for RFC 3986 compliance.
- **Witness validation spec compliance** (#15): Witness validation now checks all witnessed versions in the log chain, not just the final entry. Cumulative coverage rule implemented: a witness proof at version N satisfies all versions ≤ N, with deduplication by witness ID. Legacy single-object `did-witness.json` format is now rejected (only spec-compliant JSON array format accepted). Missing or malformed witness files correctly fail resolution when witness threshold > 0.
- **did:peer:4 long-form encoding** (#25): Encoding now follows the current peer-DID spec — contextualizes the input document, prepends JSON multicodec, multibase-encodes the result, and computes the short-form hash from the encoded document.
- **EC key encodings** (#27): `did:key` and `did:peer:0` now use compressed point encoding for P-256, P-384, and secp256k1 keys per the `did:key` specification. Malformed multicodec payloads are rejected during resolution instead of producing unusable verification methods.
- **did:peer:2 identifiers** (#28): Verification methods now use spec-defined relative IDs (`#key-1`, `#key-2`) instead of absolute IDs. Service entries use the spec-defined `#service` / `#service-1` naming pattern. Explicit `service.id` values are preserved through round-trip.

### Removed

- **`NetDid.Samples`**: Monolithic samples project replaced by per-method sample projects.

## [0.4.0] - Unreleased

### Added

- **did:webvh method** (`NetDid.Method.WebVh`): Full CRUD implementation of the DIF did:webvh v1.0 specification (did:web + Verifiable History). Supports:
    - **Create**: Genesis log entry generation with SCID (Self-Certifying Identifier) via two-pass algorithm (JCS → SHA-256 → multihash → base58btc multibase)
    - **Resolve**: Fetch `did.jsonl`, validate hash chain and Data Integrity Proofs, return DID Document
    - **Update**: Append log entries with cryptographic chaining to previous entry's `versionId`
    - **Deactivate**: Append deactivation entry with minimal document
    - **Pre-rotation**: Commit to future update keys via SHA-256 hash commitments (`nextKeyHashes`). Every update under pre-rotation must rotate keys.
    - **Witness validation**: Configurable witness threshold with weighted witness proofs via `did-witness.json`
    - **did:web backwards compatibility**: Automatic `did.json` generation alongside `did.jsonl`
    - **Versioned resolution**: Resolve by `versionId` or `versionTime` with partial chain validation
- **Data Integrity Proof engine** (`eddsa-jcs-2022`): JCS canonicalization → Ed25519 signing → multibase encoding. Reusable across DID methods.
- **`IWebVhHttpClient`** interface with `MockWebVhHttpClient` for testing
- **`DidUrlMapper`**: Maps `did:webvh:<SCID>:<domain>` → `https://<domain>/.well-known/did.jsonl`
- **`PreRotationManager`**: Key commitment computation and validation
- **`WitnessValidator`**: Witness proof validation with configurable thresholds and weights
- **`LogChainValidator`**: Full chain validation with partial validation support for versioned queries
- **`VersionTime` metadata**: `DidDocumentMetadata.VersionTime` property for did:webvh resolution output
- **W3C conformance tests** for did:webvh (57/57 DID Core checks passing)
- **Web server setup documentation**: ASP.NET Core, NGINX, Apache, Caddy, and cloud hosting configurations
- **Samples**: 7 did:webvh usage examples (create, artifacts, resolve, update, key rotation with pre-rotation, deactivate, dual-identity pattern)

### Fixed

- **Entry hash chaining** (#14): Log entry hashes now include the previous entry's full `versionId` per the did:webvh spec, preventing history rewriting attacks.
- **Witness validation security** (#15): Missing or malformed `did-witness.json` now correctly fails resolution when witness threshold > 0.
- **DID binding during resolution** (#16): Resolver now verifies that the resolved document's `id` matches the requested DID, preventing wrong-SCID resolution attacks.
- **Versioned resolution** (#20): Returns `notFound` when a requested `versionId` or `versionTime` doesn't match any entry (previously fell back to latest). Earlier valid versions can now be resolved even if later entries are corrupt via partial chain validation.
- **Pre-rotation bypass** (#21): Updates under active pre-rotation now require `updateKeys` to be provided. Both the API and chain validator reject entries that omit key rotation when pre-rotation is enabled.
- **Documentation staleness** (#18): README updated to reflect did:webvh as implemented. Installation instructions include `NetDid.Method.WebVh`. Roadmap Phase III marked as Complete.

## [0.3.0] - Unreleased

### Changed

- **did:peer purpose codes**: Aligned with the current DIF peer-DID spec. `KeyAgreement` now uses prefix `E` (was `A`). Added three new `PeerPurpose` members: `Assertion` (prefix `A`), `CapabilityInvocation` (prefix `I`), and `CapabilityDelegation` (prefix `D`). All five W3C DID Core verification relationships are now supported in numalgo 2.

### Fixed

- **DID parser validation**: `DidParser.IsValid` now enforces W3C DID Core ABNF — rejects DID URLs (fragments, queries, paths, parameters), spaces, and other illegal characters. The `Did` value object now truly guarantees syntactic validity.
- **DID URL parameter parsing**: `DidParser.ParseDidUrl` now correctly parses DID parameters (`;param=value`), modeled via new `DidUrl.Parameters` property.
- **Private JWK key leak**: `DidDocumentSerializer` no longer emits private key member `d` from `publicKeyJwk`. Only public JWK members (`kty`, `crv`, `x`, `y`) are serialized.
- **JSON-LD context objects**: Object-valued `@context` entries now round-trip correctly through serialization and deserialization. Previously they were dropped or caused `JsonException`.
- **Embedded VM dereferencing**: `DefaultDidUrlDereferencer` now finds embedded verification methods inside all relationship arrays (`authentication`, `assertionMethod`, `keyAgreement`, `capabilityInvocation`, `capabilityDelegation`) when resolving by fragment.
- **Documentation alignment**: Aligned `CLAUDE.md`, `AGENTS.md`, and `NetDidPRD.md` with actual implementation status. Only `did:key` and `did:peer` are implemented; `did:webvh` and `did:ethr` are marked as planned. W3C Test Suite conformance claims downgraded to planned.
- **did:peer numalgo 4 resolution fidelity**: `BuildResolvedDocument` now rewrites controller values matching the placeholder DID, rewrites embedded verification methods in relationship arrays, and preserves `@context` and `AdditionalProperties`. Input document now serialized as JSON-LD so `@context` survives round-trip.

## [0.2.0] - 2026-03-08

### Added

- **did:key method** (`NetDid.Method.Key`): Deterministic, self-certifying DID method. Create and resolve for all 7 key types. Ed25519 auto-derives X25519 key agreement key. Supports `Multikey` and `JsonWebKey2020` verification method representations. BLS12-381 keys use assertion-only relationships.
- **did:peer method** (`NetDid.Method.Peer`): Peer-to-peer DID method with three numalgo variants:
    - Numalgo 0: Inception key (functionally identical to did:key)
    - Numalgo 2: Inline keys and services with DIF spec purpose codes and service abbreviation encoding
    - Numalgo 4: Hash-based short/long form with SHA-256 integrity verification
- **Ed25519 to X25519 public key derivation**: Birational map for resolve-path public-key-only conversion (`IKeyGenerator.DeriveX25519PublicKeyFromEd25519`)
- **JWK from raw bytes**: `JwkConverter.ToPublicJwk(KeyType, byte[])` overload for resolve-path usage
- **Samples**: Console app demonstrating did:key and did:peer usage across all variants

## [0.1.0] - 2026-03-08

### Added

- **DID Document Model**: Full W3C DID Core 1.0 compliant data model including `DidDocument`, `VerificationMethod`, `Service`, `ServiceEndpointValue` (URI/map/set), and `VerificationRelationshipEntry` (reference/embedded)
- **DID Parsing**: W3C DID syntax validation, method extraction, and DID URL parsing (path, query, fragment)
- **Cryptographic Primitives**:
    - Key generation for Ed25519, X25519, P-256, P-384, secp256k1, BLS12-381 G1, and BLS12-381 G2
    - Sign/verify for Ed25519, P-256, P-384, secp256k1, BLS12-381 G1, and BLS12-381 G2
    - X25519 key agreement (ECDH)
    - Ed25519 to X25519 key derivation
- **BBS+ Signatures** (IETF draft-irtf-cfrg-bbs-signatures-10, BLS12-381-SHA-256 ciphersuite):
    - Multi-message signing and verification
    - Selective disclosure proof generation and verification
    - Native implementation via Rust FFI shim wrapping [zkryptium](https://github.com/Cybersecurity-LINKS/zkryptium)
- **Encoding Utilities**: Multibase (Base58Btc, Base64Url, Base32Lower), multicodec (7 key types), Base58Btc, Base64Url-no-padding
- **JWK Conversion**: Round-trip between raw key bytes and JSON Web Keys for all supported key types
- **Serialization**: DID Document serializer supporting both `application/did+ld+json` (JSON-LD with auto-computed `@context`) and `application/did+json` (plain JSON)
- **Resolver Infrastructure**: `CompositeDidResolver` (method routing), `CachingDidResolver` (TTL-based caching), `DefaultDidUrlDereferencer` (W3C section 7.2 algorithm)
- **Key Management**: `IKeyStore` interface for pluggable key storage, `InMemoryKeyStore` reference implementation, `ISigner` abstraction supporting both in-memory and HSM-backed signing
- **JSON Canonicalization**: RFC 8785 implementation for Data Integrity Proofs
- **Exception Hierarchy**: 8 domain-specific exception types
- **Result Types**: Strongly-typed results for create, resolve, update, deactivate, and dereference operations
