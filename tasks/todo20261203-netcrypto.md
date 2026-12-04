# Update NetCrypto to 1.9.1

- [x] Confirm the latest published version against the live NuGet feed and read the upstream release notes.
- [x] Update the central package pin and review the affected DID key and signing paths.
- [x] Keep `did:key` and `did:peer:0` creation consistent with resolution for existing BLS keys.
- [x] Verify the resolved package, Release build, test suites, and offline samples.
- [x] Record the dependency changes in the changelog and check the final diff.

## Review

The live NuGet feed and restored assets confirmed 1.9.1. The four new invalid-key cases failed
with the pin alone and passed after adding validation to the existing-key create paths.
Independent review confirmed that those paths validate the copied bytes they encode and retain
valid G1 and G2 keys. The PRD describes validation for existing keys and resolution.

Release build finished with zero warnings and errors. The default test run passed 2,327 cases.

| Test project | Passed | Skipped |
| --- | ---: | ---: |
| NetDid.Core.Tests | 748 | 0 |
| NetDid.Method.Key.Tests | 58 | 0 |
| NetDid.Method.Peer.Tests | 118 | 0 |
| NetDid.Method.WebVh.Tests | 604 | 0 |
| NetDid.Method.Ethr.Tests | 529 | 0 |
| NetDid.Extensions.DependencyInjection.Tests | 26 | 0 |
| NetDid.Tests.W3CConformance | 233 | 0 |
| NetDid.Method.Ethr.IntegrationTests | 11 | 7 |

All five offline samples exited 0. The `did:key` sample passed with macOS Security framework
access. The conformance report differed only by its generation timestamp, which was restored.
The branch and working-tree diff checks passed.

## PR #153 review follow-up

- [x] Demonstrate create/resolve mismatches and native-load error handling with regression tests.
- [x] Validate public-key lengths and points before creation, and distinguish native-load failures from malformed DIDs.
- [x] Document the security fixes, compatibility changes, and native platform requirements.
- [x] Repeat independent review, Release verification, and diff checks.

### Review results

The prior code accepted malformed non-BLS keys at creation and returned `invalidDid` for both
isolated blst initialization failures. The revised tests cover every supported key type, malformed
uncompressed SEC1 points with a valid X coordinate, BLS identity and non-canonical encodings on
all affected resolvers, and both native failure cases. The peer:2 creation test also verifies
that a dependency initialization failure propagates to the caller.

Malformed embedded peer:0 keys now return `invalidDid`, consistent with peer:0's use of an
embedded inception key. Dependency failures return `internalError` under NetDid's existing error
vocabulary. [DIF Peer DID method 0](https://identity.foundation/peer-did-method-spec/#method-0-inception-key-without-doc),
[W3C DID Resolution error types](https://w3c.github.io/did-resolution/#did-resolution-error-types)

Independent defensive reviews found no remaining blocking issues. NetCrypto 1.9.1 stays pinned
as requested. The changelog covers the inherited security fixes, caller-facing behavior changes,
and native platform requirements. [PR review](https://github.com/moisesja/net-did/pull/153#issuecomment-7396583236)

Release build finished with zero warnings and errors. All five offline samples exited 0. The
full suite passed 2,360 tests, and the conformance report changed only by its restored timestamp.

| Test project | Passed | Skipped |
| --- | ---: | ---: |
| NetDid.Core.Tests | 748 | 0 |
| NetDid.Method.Key.Tests | 72 | 0 |
| NetDid.Method.Peer.Tests | 135 | 0 |
| NetDid.Method.WebVh.Tests | 604 | 0 |
| NetDid.Method.Ethr.Tests | 529 | 0 |
| NetDid.Extensions.DependencyInjection.Tests | 28 | 0 |
| NetDid.Tests.W3CConformance | 233 | 0 |
| NetDid.Method.Ethr.IntegrationTests | 11 | 7 |
