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
