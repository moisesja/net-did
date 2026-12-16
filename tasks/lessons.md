# Lessons

- To stop a dependency's parser from reading data differently from the wire, check the result against the input,
  not a list of the parser's quirks. The first JWK fix refused case-variant names; Microsoft.IdentityModel also
  recognizes `keys`/`priv`/`pub` and `ToUpperInvariant` matches (`"u\u017Fe"`) without consuming them, and then
  reads a nested object's members as top-level ones, so `{"x":A,"keys":{"x":B}}` still resolved to B. The fix
  that holds is an invariant: every parameter the parser models must equal the exact-name member as written.
  Prove such an invariant independently by disabling the cheaper pre-checks and re-running the attacks.
  (PR #167 security fixes, round 6.)

- A verify gate that builds with `--no-restore` never sees NuGet audit warnings (NU19xx). For a dependency
  change, run `dotnet restore --force` on both the base and the branch and read the warnings: `main` resolved
  `Microsoft.Bcl.Cryptography` 10.0.2 (high-severity advisory) transitively, and the bump fixed it without anyone
  noticing. Before writing "update the family together", scan the owner's own published sibling packages against
  the new dependency: `DidComm.Adapters.NetDid` 1.5.1 has an open-ended NetDid range and fails to load against
  NetCrypto 2.0. (NetCrypto 2.0 upgrade review.)

- When replacing a wall-clock deadline in a test with a controllable clock, start the operation, wait for the
  checkpoint the test names, assert the run is still pending, then deliver the deadline from the test. Delivering
  it synchronously inside the dependency call only exercises the already-cancelled path, and mutations that make a
  wait ignore the token after dispatch pass. Mutation-test the converted test against the regression it guards,
  not just a slow-machine mutation. (NetCrypto 2.0 upgrade review.)

- A caller-supplied signer seam needs the same post-sign check in every DID method. did:ethr recovered each
  signature; did:webvh did not, so a signer that signed with another key than it advertised got a "successful"
  write whose log the library's own resolver rejected. When a dependency changes signer semantics (NetCrypto 2.0's
  `KeyInstanceSigner`, token checks in `KeyPairSigner`), audit how each method handles the signer's output, its
  exceptions and the cancellation token, and make the method's contract independent of the signer type.
  (NetCrypto 2.0 upgrade review.)

- When a write is followed by resolution, apply the resolver's DID syntax before acquiring
  dependencies or broadcasting. Test the invalid forms against each write entry point, and
  retain a valid mixed-case address control. For dependency cancellation around an elapsed
  deadline, test both pending and delivered callbacks. (PR #163 review round 3.)

- Check a write deadline before dispatch, then preserve the locally computed hash for an
  attempted send and promote it only on a matching receipt. Record a receipt before rejecting
  a late success. Nested read-back should enforce both remaining budgets and preserve which
  one expired so timeout classification keeps the transaction evidence. (PR #163 review.)

- When testing a deadline checkpoint, assert the expired dependency result is discarded before
  payload processing or another dependency call. Pin timer configuration separately from
  elapsed time and timer delivery. Preserve earlier regression names and explain terminal
  cases when replacing wall-clock sleeps. (PR #163 review.)

- Apply the same cumulative evidence boundary to historical selection and current metadata.
  Test with staggered witness proofs and an unwitnessed head so an all-valid fast path cannot
  hide a fallback that changes the evidence range. (PR #161, round-three review.)

- Separate the selected version’s verification obligations from the evidence range. A cumulative
  witness proof on a later published, controller-validated entry can establish an earlier version.
  Cover pruned witness files in historical resolution, treat later controller and witness checks
  separately, and preserve the earlier proof path within the same verification budget.
  (PR #161, round-two review.)

- Separate the selected document version from fields the method specification defines as current.
  When a historical response uses later metadata, authenticate the selected prefix independently
  and preserve it if later validation fails. Check malformed values in parsed entries as well
  as proof and retrieval failures. When adding metadata to a shared model, test the configured
  JSON naming policy and the fixed dereferencing property names. (PR #161 review.)

- Validate every public-key representation at a shared resolver boundary. A dependency can
  validate EC and BLS points while returning unchecked Ed25519 or X25519 lengths. Use
  representation-specific cases in tests, and check decode failures separately from validation
  exceptions before documenting the caller contract. (Issue #152 review.)

- At a method-specific resolver boundary, retain useful diagnostics with a capped, syntax-validated
  wire identifier and trusted library-owned reasons. Framework exception messages are a separate
  input source, even when nearby mapper code uses constants. For internationalized host tests,
  percent-encode the input and prove it passes generic DID parsing so the host validator runs.
  (PR #156, review round 2.)

- For an identifier rejection test, keep every component other than the one under test valid.
  A malformed SCID can prevent the resolver from reaching a domain or path rule. A transport
  control should prove that a conforming identifier reaches the injected client. Compare method
  syntax and URL transformation rules before treating a reclassified exception as full identifier
  conformance. Record the tested head and updated verification counts after syncing branches.
  (PR #156, review round 1.)

- When a resolution change follows a method-specific example, compare the full metadata prose
  with the generic DID Core and current DID Resolution rules. Document divergences, migration
  signals, and the evidence for each behavior. Check Create and dereferencing alongside latest
  and historical resolution. Rerun the pinned interoperability vectors that found the issue on
  both the current base and the fix, and report per-field deltas alongside overall suite results.
  (PR #155, review round 1.)

- When adding typed metadata to a shared public model, distinguish each method-spec field from
  interoperability extensions in the XML docs, PRD, and changelog. Check the metadata type against
  the specific method spec, the DID Core Recommendation, and the current DID Resolution document.
  Classify new public properties as a minor release even when they resolve an interoperability gap.
  Review coverage across creation, version selection, deactivation, dereferencing, and JSON omission
  when the model appears on all of those paths. (PR #154, review round 1.)

- Treat creation and resolution as a pair for embedded public keys. Validate the original SEC1
  point before compression discards its Y coordinate, and check the encoded length before minting
  the DID. Cover invalid keys and native dependency failures through the public resolver.

- When the user directs me to fix my own PR findings, own the implementation and verification
  through completion instead of creating another reviewer/fixer handoff. Rebaseline first:
  another session may already have pushed the fixes, in which case verify and finish those
  changes without duplicating or claiming their implementation. (PR #149, review round 2.)

- Worktree isolation isolates a subagent's WORKING TREE, not the repository. Every worktree shares
  the branches, the stash, and the remote credentials. During the issue #144 adversarial pass, a
  worktree-isolated agent's session pushed the branch tip straight to GitHub `main`
  ("update by push" in the `origin/main` reflog), skipping the user's PR review gate. It was made
  easy because the branch was created with `git checkout -b <branch> origin/main`, which tracks
  `origin/main`. Rules: (1) every review or red-team agent prompt forbids `push`, `commit`, `merge`,
  `reset`, `stash`, and checking out shared branches (read-only git only); (2) create issue branches
  with `git checkout --no-track -b <branch> origin/main` and push only with an explicit
  `git push -u origin <branch>`; (3) after every agent pass, compare `git ls-remote origin main`
  with the expected SHA, not just `git diff --stat`. If it happens anyway: stop the running agents,
  confirm no tag was pushed (`publish.yml` fires only on `v*` tags), and let the user choose
  revert, force-push, or keep-and-review. Never "fix" `main` unilaterally. (Issue #144.)

- A dependency bump that loosens a member from `init` to `set` is source-compatible but NOT
  binary-compatible: the accessor's signature changes, so an assembly compiled against the old
  version throws `MissingMethodException` when the new one is resolved. When raising a shared
  dependency's floor, check whether sibling packages consumers may also reference (here
  `DataProofsDotnet.Legacy` 1.3.0 against Core 1.4.0) were compiled against the old accessor, and
  write the "update the family together" note in the CHANGELOG. An upstream changelog that says
  "source-compatible" is not a binary-compatibility claim. (Issue #144 adversarial review, F1.)

- A derived-service dedup check and the dereferencer that selects that service must accept the
  same identifier spellings. If Core normalizes a bare selector such as `files` to `#files` but a
  method projection recognizes only relative/absolute fragment forms, it emits two services for
  one normalized id. Centralize or mirror the equivalence set, test every accepted spelling, and
  canonicalize compatibility artifacts to the target method's normative form. Separately, when a
  reviewer proposes changing a spec error code, check the method-specific algorithm before the
  generic registry: did:webvh v1.0 explicitly mandates `invalidDid` for an unsupported path/WHOIS
  endpoint scheme even though generic DID Resolution defines `invalidDid` more narrowly. (PR #142
  review round 1.)

- An optional cache must not change the default-off path's peak retention. If validation always
  materializes a cacheable raw representation and appends it unconditionally, the feature can hold
  large wire strings for the full traversal even when no cache will be written. Allocate the raw
  history collector only after the opt-in and finality capability succeed, retain only blocks at or
  below the finalized watermark, and enforce the raw aggregate budget while collecting rather than
  only during the later cache-write copy. (Issue #118 adversarial review.)

- Do not ask for plan approval for PR reviews. Reviewing a PR is read-only analysis plus the explicitly requested GitHub review/comment action, not source implementation; inspect, validate, and post the review directly.
- When the user corrects or narrows a request mid-thread, restate the corrected scope explicitly in the next work pass and revalidate only that scope before taking issue-tracker actions.
- CLAUDE.md "Plan First" / "Verify Plan" means: for any non-trivial task (≥3 steps or architectural decisions), write the plan to `tasks/todo{timestamp}.md` AND present it to the user for approval BEFORE editing any source files. Writing the plan file is not the same as getting approval — use `EnterPlanMode` / `ExitPlanMode` (or an explicit "OK to proceed?" check) and wait for a yes. A user constraint like "stay on this branch" is a scope guardrail, not approval to skip the plan-review step.
- A crypto→NetCrypto-style migration is a project-wide *public-API type-namespace swap* (`KeyType`/`ISigner` move from `NetDid.Core[.Crypto]` to `NetCrypto`), NOT a folder delete. The types flow through public DID-method signatures across src + samples + ALL test projects, so it must be one atomic pass — a piecemeal "Phase 1 warm-up" cannot compile in isolation: while net-did's types still exist, adding `using NetCrypto;` alongside `using NetDid.Core.Crypto;` makes `KeyType`/`DefaultKeyGenerator`/etc. ambiguous (CS0104). Correct order: delete the in-repo sources FIRST (removes the collision), THEN swap usings, THEN build-iterate.
- zsh does NOT word-split unquoted `$var` like bash. `perl -i -pe '...' $files` passes the whole newline-joined blob as one argument ("File name too long"). Use `find … -exec perl -i -pe '…' {} +` (and exclude `obj/`/`bin/`) for bulk in-place edits.
- When a test reaches an `internal` method that moved to NetCrypto (e.g. `DefaultCryptoProvider.DecompressEcPoint`), don't delete the whole test — re-express it against a public path. `JwkConverter.ToPublicJwk(keyType, compressedKey)` expands a compressed SEC1 point to X/Y; `Base64UrlEncoder.DecodeBytes(jwk.X/.Y)` recovers the coordinate bytes.
- Conformant Data Integrity (`eddsa-jcs-2022`, DataProofsDotnet) signs `SHA-256(JCS(proofConfig)) ‖ SHA-256(JCS(document))` — the **proofConfig (verificationMethod, created, proofPurpose, type, cryptosuite) is part of the signed bytes**, unlike net-did's old document-only signing. Consequences when migrating: (1) a proof field like `verificationMethod` can no longer be edited after signing (a test that stripped the `#fragment` post-hoc had to re-sign with the stripped form instead); (2) on verify, pass the wire `created` string **verbatim** (no `DateTimeOffset.Parse`/reformat) or the recomputed proofConfig won't match; (3) `CreateProofAsync` **requires** `proofOptions.VerificationMethod` (net-did used to auto-derive it) — set `did:key:{mb}#{mb}` explicitly.
- The DID-method-aware proof-signer parser (did:key URL → multibase, with the DID==fragment anti-spoof check) has **no home upstream** — DataProofsDotnet's dependency direction forbids DID parsing. Keep it in net-did (relocated to an internal `NetDid.Method.WebVh` helper) and feed the extracted multibase to `PublicKeyMaterial.FromMultikey`.
- A timeout/limit knob layered on top of a framework default must turn in BOTH directions.
  `HttpClient.Timeout` (100s default) enforces itself via its own internal linked token, so a
  per-request CTS knob can shorten but never lengthen the effective timeout — a configured value
  above 100s silently still caps at 100s. When adding such a knob, neutralize the hidden default on
  resources the library owns (`Timeout.InfiniteTimeSpan` on both the owned fallback client and the
  DI `ConfigureHttpClient` path), leave caller-injected resources untouched, and add a test for the
  raise-above-default direction, not just the lowering one.
- Security restrictions that intentionally remove a previously tested workflow are breaking
  changes even when they are secure-by-default fixes. Document every affected public path, whether
  customization can bypass the restriction, and the supported replacement workflow.
- Map malformed content only at the trust boundary that consumed it. A fetched did:webvh log with
  an invalid timestamp is `invalidDidLog`; catching that parse failure locally avoids relabeling
  unrelated format errors or changing Create/Update exception contracts.
- "Take it as far as possible without prompting" does NOT extend to merging PRs into main.
  Opening the PR is the autonomous boundary; the user reviews and merges (or explicitly says
  "merge it" per-PR). Plan-approval of a step that says "merge on green CI" is still weaker
  than the user's standing review gate — pause at the PR and hand off.
- Writer/reader parity inside one library is NOT spec conformance. Before publishing a
  security contract about a spec-governed format, verify the claim against the NORMATIVE
  spec text (fetch the spec source; quote the rule). did:webvh v1.0 authorizes a
  pre-rotation entry with the CURRENT entry's own updateKeys — the prior-keys rule only
  holds when pre-rotation is inactive. NetDid deviated and my #91 evidence contract
  ("keys authorized to sign the next entry") repeated the deviation as a promise (#93).
- `JsonDocument.Parse` (default options) ACCEPTS duplicate JSON members and keeps the LAST one.
  For a spec-governed format where "every supplied X is validated" is the security contract, a
  decoy duplicate (`"proof":[{bogus}],"proof":[valid]`) smuggles an unvalidated member past the
  check. Parse untrusted document JSON at the trust boundary with
  `new JsonDocumentOptions { AllowDuplicateProperties = false }` (recursive; catches nested dups)
  and map the `JsonException` to the format's invalid-content error. (Issue #101 PR review.)
- Do NOT "preserve and accept" arbitrary members of a signed structure you do not evaluate in the
  name of interop. Accepting a Data Integrity proof carrying `previousProof`/`expires`/`id`/`domain`
  you never resolve/enforce is a FALSE validation claim (dangling chain refs, elapsed expiry pass
  silently). For a narrow method profile (did:webvh controller proof = type/cryptosuite/
  verificationMethod/created?/proofPurpose/proofValue), REJECT any out-of-profile member. Then the
  modeled fields are the whole proof, verification is byte-faithful, and no raw-JSON carry is
  needed. "Fully interoperable" means interoperating with what the method actually emits, not
  accepting every superset the base spec permits. (Issue #101 PR review.)
- A dedup/identity key that joins nullable strings is unsound: `Created ?? ""` folds absent
  (`null`) and present-empty (`""`) — DISTINCT signed configs — to one key, and a shared separator
  can be injected by field contents. Use a value TUPLE
  (`HashSet<(string, string, string, string?, string, string)>`) so components compare
  independently and `null != ""`. A string-join identity over attacker-controlled fields is a
  collision waiting to skip a distinct invalid item behind a valid one. (Issue #101 PR review, F1.)
- An arbitrary count cap (e.g. "max 100 proofs") that rejects otherwise schema-valid input is a
  baseless compatibility break, not a DoS control. Bound work by structure instead: stop at the
  first failing item, and dedup byte-identical items (verify once). With deterministic Ed25519
  (one key ⇒ one valid signature over a fixed message), distinct passing proofs ≤ active keys, so
  no cap is needed and no conforming log is rejected on count. (Issue #101 PR review, finding 3.)
- After a reworked fix that materially changes the design (removing a field, adding a trust check),
  re-run the FULL adversarial review on the NEW surface — do not assume the prior clean verdict
  carries over. The rework's own new dedup introduced a fresh soundness bug the second pass caught.
- Do NOT hand-roll a subset of a complex signed-format algorithm (W3C Data Integrity: type/suite/
  purpose/expires/previousProof-chains). Delegate verification to the library that owns it
  (DataProofsDotnet's `DataIntegrityProofPipeline`) and contribute only the method-specific POLICY
  via an `IVerificationMethodResolver` (did:key anti-spoof + updateKeys membership + assertionMethod),
  plus `ProofVerificationOptions` (ExpectedProofPurpose, VerificationTime=versionTime for the
  expires policy). Re-implementing DI semantics piecemeal produced three rounds of review findings
  (issue #101 / PR #102). Feed the pipeline the entry serialized WITH full-fidelity proofs; an
  entry-hash check already runs before proof validation, so the non-proof content is proven
  byte-faithful to the signed bytes.
- A "deterministic Ed25519 ⇒ one valid proof per key" work bound is FALSE: eddsa-jcs-2022 signs the
  whole proof configuration, and `created` is attacker-chosen, so one key mints unlimited distinct
  valid proofs by varying `created`. Never derive a work bound from signature determinism over a
  mutable message. Bound verification with an explicit, documented, configurable resource budget
  (proofs per entry) over an already size-capped fetch. (Issue #101 PR review round 2.)
- A JSON-Schema field list that is "required at minimum" with additionalProperties OPEN means extra
  members (`id`, `expires`) are CONFORMING; rejecting them is an interop regression, not hardening.
  Preserve and VALIDATE them (or document a deliberate, labeled limitation) — do not silently reject
  and call it "the profile." (Issue #101 PR review round 2, reversing my own round-1 narrowing.)
- Map JSON-ACCESS failures at the parse trust boundary, not just JsonException. `JsonDocument.Parse`
  accepts a token like `"\uD800"` but `GetString()` throws `InvalidOperationException` on decode; a
  `catch (JsonException)`-only boundary lets it escape to `notFound`. Catch the JSON-access set
  (`InvalidOperationException`/`KeyNotFoundException`/`OverflowException`/`ArgumentException`/
  `JsonException`) → the format's invalid-content error. (Issue #101 PR review round 2, F3.)
- Treat caller-supplied interface-typed collections (IReadOnlyList<T> etc.) as adversarial
  code at trust boundaries: an implementation can return different contents per
  enumeration (TOCTOU). Snapshot ONCE at entry and use the private copy for validation,
  comparison, hashing/signing, serialization, and reported evidence. A post-return
  defensive copy alone only fixes the last read. Adversarial review must model hostile
  implementations of interfaces, not just mutation of concrete List<T>.
- Document security postconditions in their exclusive/complete form: membership checks
  ("new key present, retired key absent") admit supersets with unexpected extra keys;
  exclusive rotation requires set-equality against the intended post-rotation set.
- When the user confirms that the checkout or branch changed between planning and approval,
  re-baseline branch, HEAD, status, and diff before editing; do not carry dirty-worktree
  assumptions from the planning turn into implementation.
- Before implementing significant or breaking work from `main`, create a dedicated issue branch
  immediately after plan approval and before the first source edit; re-baselining `main` is not a
  substitute for establishing the implementation branch.
- Preserve-mode / "carry the previous value forward" is a fidelity trap for a signed format.
  did:webvh Update with `NewDocument == null` took `previousEntry.State` (the TYPED model) into a
  freshly built head entry, which re-serialized through the lossy `DidDocumentSerializer` and
  silently DROPPED signed nested members the model doesn't surface (e.g. `verificationMethod[i].x-ext`
  — `VerificationMethod` has no `AdditionalProperties`; only `DidDocument`/`Service` do). The head is
  then hashed/signed over the reduced state, so the erasure is invisible. Round-3 fixed republished
  PRIOR entries via whole-entry wire provenance but missed the NEW head. Fix: a second
  `ConditionalWeakTable<DidDocument, WireState>` keyed by the parsed document reference re-emits the
  raw state verbatim while a modeled fingerprint still matches; a `with`-clone (new ref) or a
  model-visible mutation falls back to modeled. A fingerprint over a LOSSY serialization does NOT bind
  model-invisible members — sound only because the sole provenance-registered doc reaching a signed
  head is the internal parsed `previousEntry.State` (no caller reference), and a supplied `NewDocument`
  is deep-copied to a fresh unregistered reference. State the guard's precondition as "model-visible
  change", not "any change". (Issue #101 PR #102 final adversarial round, F1.)
- Snapshot the caller's DID DOCUMENT once at the update trust boundary, not just the parameter
  collections. `DidDocument` holds interface-typed collections (`IReadOnlyList<>`,
  `IReadOnlyDictionary<string,JsonElement>`); a hostile implementation returns different contents per
  enumeration, and Update reads the document across an `await` (hash → sign → publish → did.json →
  reported result), so the published bytes can diverge from the signed bytes. `SnapshotDocument` =
  `Deserialize(Serialize(doc, JsonLd))` materializes concrete collections; every downstream stage,
  including the `Id == did` binding check, uses the private copy. Even when an inner serializer
  enumerates a field twice, the snapshot is discarded intermediate output — the frozen concrete copy
  is what everything after reads, so hash == publish by construction. (Issue #101 PR #102 F2.)
- Enforce a spec's "every entry" identity invariant at the ONE chain-validation choke point, not in a
  branch. did:webvh v1.0: the SCID segment of `state.id` MUST equal `parameters.scid` "for every
  entry's state.id, not just the first ... independently of portability" (only host/path may change).
  NetDid checked `State.Id == did` on the TARGET only and ran a per-entry `HasConsistentScid` helper
  solely in the deactivated-tail metadata branch, so a genuinely signed middle/genesis entry with a
  foreign SCID resolved. Fix: one `ValidateStateScidConsistency` call for genesis + every subsequent
  validated entry inside `ValidateChainWithPerEntryParams` — resolution maps it to `invalidDidLog`,
  and Update/Deactivate inherit writer parity through the same `ValidateChain`. Compare SCID-level
  (keeps portable renames valid), pin the method with `StartsWith("did:webvh:")` (ExtractScid alone
  returns a segment for sibling methods like `did:webvhevil:`), and reject empty/missing/malformed
  ids. Moving the check ahead of a later `ArgumentException` identity binding changes the thrown
  exception TYPE for forged logs (now `LogChainValidationException`) — update the pinning tests and
  note it in the CHANGELOG. (Issue #101 PR #102 F3.)
- Adversarial subagents that run `git stash`/`git checkout` to test pre-fix behavior can CLOBBER the
  working tree they were told to review: a `git checkout -- <tracked file>` reverted my uncommitted
  test edits (an added test + two assertion changes) while leaving untracked new files alone, and the
  stash list came back empty. After any adversarial pass that reports "tree restored to WIP" or
  "reverted my changes", re-run `git diff --stat` and the FULL suite before trusting green — a
  dropped edit reads as a passing baseline. Prefer giving review agents a read-only worktree, or
  re-verify the diff is intact afterward. (Issue #101 PR #102 final adversarial round.)
- The ≥3-steps non-triviality test counts the WHOLE task workflow (tests, verification,
  adversarial review, PR), not the size of the source diff. A two-line fix driven through the
  full issue-fix cycle is non-trivial and requires plan approval BEFORE the first edit. Neither
  a maintainer-authored issue that prescribes the exact fix, nor an "operating autonomously"
  session mode, waives the plan-approval gate — autonomy governs how to work within the
  workflow, not whether its gates apply. Do not invent carve-outs to skip approval; when in
  doubt, present the plan and wait. Corollary (same thread): the gate is a BEFORE-work gate —
  once the work is done and corrected, do not stage a retroactive approval pause on simple
  remaining steps; acknowledge, capture the lesson, and finish.
- A DoS bound on untrusted-remote traversal must cover COUNT *and* aggregate BYTES *and*
  aggregate WALL-CLOCK — a count-only cap is byte- and time-blind. did:ethr resolution added
  a hop cap + event-count cap, but an adversarial re-attack showed: (a) one large-value
  attribute event per hop stays under the count cap yet retains ~response-cap bytes/hop →
  multi-GB heap OOM; (b) the VersionTime path fanned out one `eth_getBlockByNumber` per event
  with no overall deadline (and `versionTime` is attacker-supplyable via the DID-URL query);
  (c) hops × per-request timeout = hours. Fix all three with ONE coherent pass: an aggregate
  retained-byte budget (32 MiB), an overall resolution deadline via a linked CTS spanning the
  whole walk + post-walk fan-out (when the DEADLINE token fires, `ct.IsCancellationRequested`
  is false so it maps to notFound instead of propagating), and realistic count caps. A
  per-request cap does NOT imply an aggregate cap. (PR #104, did:ethr adoption of #70.)
- Adopting a fork PR of a whole new subsystem is NOT just conflict resolution — the adopted code
  becomes ours and needs the full gate. Here the crypto swap reviewed clean but the trust-boundary
  lens found 5 pre-existing CONFIRMED issues (1 CRITICAL) in the contributor's resolver, and a
  re-attack found 3 more residuals in our own fixes. Run `adversarial-review` on the ENTIRE adopted
  diff (worktree-isolated agents), and re-attack the fixes — the first fix pass often has a deeper
  residual (count caps → aggregate caps). Converge when residuals collapse to one inherent, DOCUMENTED
  trust property (a single untrusted RPC endpoint can forge a self-consistent history — integrity, not
  availability), not to "no more findings". Preserve the original author's commits (merge, don't squash)
  so credit survives when the superseding PR lands. (PR #104 adopting #70 by @mirceanis.)
- A Core serializer change ripples through EVERY method's round-trip and any fingerprint
  built on modeled serialization — run the FULL suite, not just the method you're targeting.
  Fixing VerificationMethodJsonConverter.Read to capture AdditionalProperties (so did:ethr's
  publicKeyHex round-trips) changed did:webvh's #101 state-provenance fingerprint (which hashes
  the modeled serialization), breaking one LogEntryWireProvenanceTests assertion. When a
  security-property test breaks after an unrelated-looking change, DON'T just make it pass:
  determine whether the property was WEAKENED or the test's proxy became OUTDATED. Here the
  fingerprint became strictly more faithful (models more members → detects more changes → drops
  fewer signed members), which strengthened #101; the test's "modeled fallback drops VM members"
  proxy was the outdated part. Verify the fingerprint is computed consistently at parse- and
  serialize-time before concluding "safe", and record the cross-cutting effect in the commit +
  PR reply so the reviewer sees why their #101 test changed. (PR #104 review round.)
- "Avoid whack-a-mole" means closing residuals the reviewer's own comment already hinted at,
  even when they sanctioned a simpler option. The #1 fix could use stable-sort-by-block OR
  (block, logIndex); the reviewer listed logIndex first. I shipped stable-sort, then the
  adversarial re-review flagged that it trusts intra-block response order — exactly the gap
  logIndex closes. Doing the logIndex sort proactively (before re-review) would have saved a
  round. When a reviewer lists two options and one is strictly more robust, prefer the robust
  one unless it is materially more work. (PR #104 review round.)
- A security fix is complete only when it closes the invalid-state CLASS, not the one fixture
  named in a review. For untrusted ordered inputs, test mixed valid+invalid batches as well as
  all-invalid batches; require presence, syntax, and uniqueness of ordering metadata; validate
  source/identity/block invariants at the same choke point; and reject invalid selector syntax
  before external I/O. In PR #104, accepting one good event beside a malformed revoke, defaulting
  a missing `logIndex` to zero, and treating malformed historical options as "latest" were all the
  same fail-open pattern. Build the negative-state matrix before implementation, then re-attack
  the whole matrix after the fix to avoid reviewer/fixer whack-a-mole.
- Do not impose strict monotonicity on a lower-resolution projection of an ordered clock without
  proving the projection preserves strictness for every supported backend. Aurora feeds a
  nanosecond NEAR timestamp to the EVM but exposes `TIMESTAMP` in whole seconds, so distinct ordered
  blocks can legitimately compare equal. For historical prefix selection, block number supplies
  order: require timestamps to be non-decreasing and reject only a decrease. Pair the negative
  regression with an equal-value positive case so "hardening" cannot become honest-input denial.
- At an untrusted wire boundary, distinguish a schema-optional member from a malformed present
  member. Ethereum's canonical Log schema makes `removed` optional: absence is compatible with a
  canonical log, while explicit `true` must be rejected and explicit `null`/non-Boolean values are
  malformed. Do not turn an optional advisory flag into a required compatibility gate unless the
  protocol defines omission as unsafe; a hostile provider that omits it could already lie with
  `false`.
- When a dependency's public API is the thing blocking a feature, ask whether the fix belongs
  UPSTREAM before designing a local workaround. did:ethr needed recoverable secp256k1 signing
  over a caller-computed digest; `ISigner` cannot express it (it SHA-256-hashes internally and
  returns no recovery id). My plan defined a net-did-local `IEthereumDigestSigner` — the user
  asked "Can the ISigner issue be fixed upstream? Should it?" and the answer was yes on both:
  NetCrypto already owned the primitive (`Secp256k1Recoverable`), so the abstraction belonged
  next to it, and a local interface would have forked the signer ecosystem (an HSM/key-store
  key would work for did:webvh but not did:ethr). The test for "upstream vs local": does the
  dependency already own the primitive, and would a local interface force other consumers to
  reimplement it? If yes to either, file it upstream. Keep the boundary the upstream library
  documented — NetCrypto's FR-12 ruling puts keccak and EVM v-encoding in the wallet layer, so
  those stayed in net-did.
- "Filing an issue" and "implementing the fix" are separate asks across repo boundaries. When
  a cross-repo dependency appears mid-task, propose the split and let the user choose who
  implements — here the user said "I will fix the crypto-dotnet library separately. Just file
  the issue with as much detail as possible along with justification." A cross-repo issue is a
  SPEC handoff, not a bug report: include the exact proposed API, the implementations and their
  input contracts, the boundary it must not cross, the test matrix, the chores (PublicAPI.txt,
  CHANGELOG, version), and — most importantly — the JUSTIFICATION for why it belongs there
  rather than downstream. Then keep building everything that doesn't depend on it and mark the
  blocked phases explicitly.
- A dev node is NOT a conformance oracle for consensus rules. Anvil accepts high-S signatures
  and wrong-chain-id transactions that mainnet consensus rejects, so negative tests for EIP-2
  low-S and EIP-155 replay protection FAIL against Anvil while passing against a stricter
  in-memory emulator. Split the oracles deliberately: the real node proves contract semantics
  and calldata/bytecode correctness; the emulator proves consensus-grade validation. Say which
  oracle covers which class in the test file, or a later reader will "fix" the strict one to
  match the permissive one.
- Wall-clock-boundary assertions need slack on a real chain. ERC-1056 revocation sets
  `validTo = block.timestamp`, and the JS-compatible resolver keeps an entry while
  `validTo >= now`, so a revocation only takes effect the NEXT whole second. Against an
  emulator with a controllable clock this is invisible; against a live node the assertion is
  flaky until you step the clock past the boundary. When a spec's validity comparison is
  inclusive, either advance the clock explicitly or assert after the boundary — never assume
  "the write landed" means "the effect is visible".
- A NORMATIVE SPEC CAN BE WRONG ABOUT ITS OWN DEPLOYED CONTRACT — verify security claims
  against the artifact that enforces them, not only the prose. The did:ethr spec states that
  deactivation via `changeOwner(0x0)` "is irreversible" and that "no further changes to the DID
  document are possible". The deployed ERC-1056 registry does not enforce that: `identityOwner()`
  is `owner != address(0) ? owner : identity`, so zeroing the owner slot returns control TO THE
  IDENTITY ADDRESS. An EOA identity whose key survives can write again, and a later non-zero
  `DIDOwnerChanged` clears the `deactivated` flag entirely. I had copied the spec's claim into
  README, the PRD, XML docs, and a sample comment. The earlier lesson said "verify the claim
  against the NORMATIVE spec text"; this extends it: when the spec describes what a piece of
  code does, the code is the higher authority. Read the contract/reference implementation, and
  when they disagree, document the OBSERVED behavior and name the divergence.
- A mock that is wrong in a security-relevant direction does not just miss bugs, it MANUFACTURES
  false conclusions. The chain emulator transcribed `identityOwner` as a plain dictionary lookup
  instead of the contract's zero-means-self rule. Offline, deactivation therefore looked like a
  permanent lock — and a second red-team agent, reasoning against that emulator, reported
  "post-deactivation write REJECTED", the exact opposite of what real bytecode does. Two
  defences: (1) transcribe contract logic line-by-line from the source and cite it in a comment,
  never paraphrase from memory; (2) run at least one DIFFERENTIAL test per security-relevant
  behavior — same scenario against the mock and against the real thing — because a mock's errors
  are invisible to every test that uses only the mock.
- Fixing a finding can encode the same misconception in a new place. Round 1 "fixed" the
  zero-owner case by reporting an EMPTY set of effective update keys ("nobody can update"),
  which was just the permanence myth in another form; the correct answer is the identity address.
  When a fix asserts something about the world rather than about the code, re-derive it from the
  authority (here: read the owner back from the chain) instead of hard-coding the conclusion.
- Scope a security refusal to the vulnerable operations, not the vulnerable-looking situation.
  The legacy ERC-1056 nonce divergence only breaks owner/delegate meta-transactions (their
  preimage reads a slot nothing increments); attribute meta-transactions read the slot that IS
  incremented and stay single-use. My first guard refused all meta-transactions once ownership
  had moved, which broke a legitimate, demonstrably-safe path — caught by an existing test
  failing. A guard that denies honest input is a defect too; derive the predicate from the
  mechanism, not from the scenario in the exploit report.
- Validate BOTH halves of a name/value pair at a write boundary. Round 2 rejected non-ASCII
  attribute NAMES (the resolver decodes ASCII) but left VALUES unchecked, so writing the
  spec-canonical `did/pub/Secp256k1/veriKey/hex` with a non-key value landed on-chain and then
  threw inside the document builder — resolution returned notFound for the ENTIRE DID, for the
  attribute's 10-year validity. One API call permanently bricked the identity. Two rules: (a)
  when you harden one field of a structure, enumerate the sibling fields that reach the same
  consumer; (b) a per-entry decode failure must degrade THAT ENTRY, not the whole document —
  fail-closed belongs to authorization/history integrity, not to one optional key's encoding.
  The tolerant read is also the interoperable one: an attribute another tool wrote that we
  cannot decode should not erase a DID we can otherwise resolve.
- A `try` block that wraps "the risky part" leaves the epilogue unguarded, and fixes tend to
  RELOCATE that gap rather than close it. The landed-transaction evidence fix wrapped the
  submission loop; the very same fix then ADDED a post-loop chain read, so a malformed response
  there — plus cancellation before it, plus a resolve failure — reported "nothing landed" while
  transactions sat on-chain. When the invariant is "after side effects begin, every exit path
  carries the evidence", the guard must span from the first side effect to the return, not
  around the loop that produces them.
- Report the effect, not the bookkeeping. The hash-echo verification threw AFTER
  `eth_sendRawTransaction` had already accepted the bytes, so the operation never reached the
  landed list even though the chain applied it — the evidence was not merely missing but WRONG,
  which is worse: a caller trusting it double-applies on retry. Record a side effect at the
  moment it becomes possible (broadcast), not at the moment you finish validating the response.
- Two ceilings on two node-controlled factors do not bound their product. Capping gas PRICE at
  5,000 gwei and gas LIMIT at 3M still authorized 15 ETH per transaction. Bound the quantity the
  user actually cares about — total fee — not only its inputs; a per-factor cap reads like
  protection while leaving the real exposure at the product of the caps.
- Strictness that a legitimate backend cannot satisfy is a defect, not rigor. Rejecting high-S
  signatures looked like sound EIP-2 hygiene but broke every HSM whose PKCS#11 `CKM_ECDSA` does
  not normalize — contradicting the same change's "HSM keys work" claim. The malleable twin is a
  valid signature over the same digest recovering to the same key, so canonicalize (s' = n-s,
  flip recid) instead of refusing. Before adding a validity check on data from a pluggable seam,
  ask which real implementations produce the form you are about to reject.
- `Exception.Data` on an exception thrown by a pluggable dependency is UNTRUSTED INPUT, not an
  internal side channel. Reserved-looking string keys provide no provenance: an injected RPC
  client used them to forge a "confirmed" transaction before any receipt existed and suppress
  the real local candidate hash. Carry security-relevant lifecycle state in a private typed
  object owned by the pipeline, bind receipts back to the locally computed request hash at the
  outer trust boundary, and only then project sanitized evidence onto the public exception.
- A deadline is not an overall bound if it starts after pre-flight or merely passes a token to
  an injectable implementation. Start the clock before the first awaited dependency and apply
  the bound to the returned task (`WaitAsync`), so an implementation that ignores cancellation
  cannot hang the operation. When mapping cancellation, prove WHICH token fired; a spontaneous
  dependency `OperationCanceledException` is not evidence that the internal deadline elapsed.
- Typed side state is not enough if the final projection still writes into a dependency-owned
  exception. `Exception.Data` is virtual; a custom RPC exception can throw from its getter or
  expose a read-only dictionary, replacing the real failure exactly when the locally computed
  hash must escape. Fold typed state first, then project it onto a fresh library-owned exception
  with known-writable metadata; retain the hostile exception only as the inner cause.
- Treat the whole dependency exception as untrusted, not only its `Data`: `Exception.Message`
  is virtual too. A custom transport exception that threw from `Message` defeated the first
  fresh-carrier fix before evidence could be attached. Carrier construction must use fixed
  library-owned text (or text from an exact known-safe type) and retain the dependency exception
  opaquely as `InnerException`; diagnostic formatting must never be on the evidence-critical
  path.
- Commit the real fix BEFORE any revert/mutate/restore dance. `git checkout <file>` restores
  the last COMMITTED state, so restoring after a mutation run clobbers an uncommitted fix in
  the same file (the #109 dedupe fix vanished this way; caught only because `git diff --stat`
  was re-checked afterwards, per the existing clobber lesson). Sequence: commit fix → mutate →
  run → `git checkout` restore → verify diff intact.
- Do not serialize PR-opening behind an adversarial RE-ATTACK of a fix the finder itself
  already validated. Round-1 findings gate the PR; a round-2 re-attack on a Low-severity,
  probe-validated rework can land as a PR comment (and a follow-up commit if confirmed)
  instead of blocking the open PR — the user pinged "taking too long" exactly here. Post the
  PR, let the re-attack arrive asynchronously, fix on the branch.
- A `static` lambda stops CLOSURE capture, not EXECUTION-CONTEXT capture. `ContinueWith`
  (and awaiter registration generally) snapshots the current ExecutionContext, so a
  long-lived/permanent continuation silently pins the registering request's AsyncLocal graph
  (HttpContext, Activity baggage, credentials) for the antecedent's lifetime. Register
  observers/monitors under `ExecutionContext.SuppressFlow()` (guard `IsFlowSuppressed` for
  already-suppressed callers) and pin with an AsyncLocal-payload + WeakReference test that
  keeps the antecedent ROOTED while asserting the payload is collectible. (PR #113 review.)
- Attach recovery/bookkeeping state only when the failure mode it serves can actually occur,
  not eagerly on every call. The eager observer put a table insert + continuation on paths
  that can never abandon (completed tasks — the in-memory signer's every write). Structure:
  fast-path out states where the hazard is impossible, and attach in the code path where the
  hazard materializes (the cancellation catch). Pin hot-path cost DIFFERENTIALLY against the
  bare primitive so the baseline cancels out of the assertion. (PR #113 review.)
- `GC.GetTotalMemory` is a process-global oracle — invalid under parallel test runners.
  Count the specific resource on the specific object (reflection into the continuation slot,
  failing loudly if the BCL field moves) or use WeakReferences. And an "unobserved fault does
  not escalate" assert is only probative if the faulted task is COLLECTIBLE when finalization
  is forced — scope ownership into a helper frame; a rooted task never escalates regardless.
- A lexical source guard must be whitespace-tolerant AND pin the positive inventory
  (per-file expected call-site counts): banning `.WaitAsync(` alone misses `.WaitAsync (`
  and — worse — cannot see a DELETED wrapper, which silently un-bounds the await it guarded.
- Scale process to the change's severity, and never queue a SECOND blocking review round.
  A Low-severity test-harness/doc fix gets one adversarial pass at most; once its CONFIRMED
  findings are fixed and re-verified, OPEN THE PR — a re-attack of the rework lands as a PR
  comment + follow-up commit, not a gate. The user pinged "what takes so long" on issue #112
  (a harness ergonomics fix) exactly while a round-2 re-attack was being queued — the same
  failure mode as the earlier "taking too long" lesson, now from proportionality: ceremony
  (two agents, containerized oracles, doc sweeps) is justified by what the diff can break,
  not by the workflow's default shape.
- Bound the DEPENDENCY task at its own await site, not a wrapper task you created around
  your own state machine. Wrapping ResolveFromChainAsync (our task) in WaitAsyncObserved
  "returned control" on deadline but abandoned the inner machine at its bare
  `await rpc.X(...)` — one retained continuation per resolution on a shared hung
  dependency task, and a late completion resumed every abandoned machine into a
  post-deadline RPC fan-out. The existing "apply the bound to the returned task" lesson
  means the task RETURNED BY THE DEPENDENCY: wrap each rpc/signer await (the write path
  already did — symmetry with existing call sites was the tell). Prove it with a
  shared-TCS regression: N concurrent ops, continuation-slot count ≤1, late completion
  ⇒ zero further dependency calls. (PR #122 round 2.)
- Truncating attacker-controlled data AFTER materializing it is not a bound.
  `error.ToJsonString()[..1024]` first serialized the full node — default JSON-encoder
  escaping amplifies ~6x, so a near-response-cap error transiently allocated ~192 MiB
  before the slice. Bound at the point of EXTRACTION: read only the schema's scalar
  members (numeric code, ≤256-char prefix of the message string the DOM already holds),
  never serialize the hostile node. Generalize: for any cap, ask what has already been
  allocated/computed by the time the cap applies. (PR #122 round 2.)
- Exact runtime type is provenance ONLY for types hostile code cannot construct. A public
  exception type with a public ctor can be thrown by an injected dependency carrying
  arbitrary text, so `GetType() == typeof(PublicException)` does not make its Message
  trustworthy. For caller-facing diagnostics from a catch, publish fixed library-owned
  text and select the category via an internal sealed marker exception type
  (uninstantiable outside the assembly). And a guarded log call's FALLBACK needs its own
  guard: providers can throw on every Log call — logging must end in a final swallow to
  preserve a never-throw contract. (PR #122 rounds 1-2.)
- Do not claim current-spec conformance from memory of an older vocabulary: the W3C DID
  Resolution draft moved to RFC 9457 error OBJECTS (https://www.w3.org/ns/did#INTERNAL_ERROR
  type URIs, empty didDocumentMetadata on failure); the camelCase string codes this library
  uses are the legacy DID Spec Registries form. When staying on a legacy form deliberately
  (ecosystem compatibility, one-PR scope), say so explicitly in docs/PR and file the
  migration issue — a reviewer reading the current TR will otherwise refute the claim.
  (PR #122 rounds 1-2, issue #123.)
- "Bound the dependency await" has a THIRD leg: already-completed tasks. WaitAsync(Observed)
  deliberately lets a completed task beat a fired token, so a token-ignoring dependency
  returning COMPLETED tasks keeps the whole loop synchronous and the deadline never
  interrupts it — 1,000 post-cancel RPC calls in PR #122 round 3. A cancellation bound is
  three checks, not one: (1) wrap the pending task (WaitAsyncObserved), (2) observe/dedupe
  abandonment, (3) `ct.ThrowIfCancellationRequested()` before every dependency call and per
  loop iteration on the completed-task fast path. Test BOTH modes: shared-pending task AND
  completed-task fast path (cancel mid-loop ⇒ exactly one further call issued: zero).
- When a bounded-extraction design keeps failing review, switch from bounding the DATA to
  eliminating the READ. Extracting a "capped prefix" of an attacker string still (a)
  materializes the full decoded value first (JsonValue.TryGetValue<string> allocates all of
  it — the DOM holds UTF-8, not the decoded string), (b) forwards decoded control chars
  (CR/LF/ESC/U+2028) into logs, and (c) can split surrogate pairs. Only a value with an
  intrinsically bounded type (a JSON number via TryGetValue<long>) is safe to surface.
  Fixed diagnostic + numeric code = bounded by construction; three review rounds of caps
  and sanitizers were all dominated by simply not reading the member.
- Touching how a JsonObject/JsonNode member is ACCESSED changes which exceptions escape:
  lazy JsonObject materialization throws ArgumentException on duplicate keys, so replacing
  `node.ToJsonString()` (serializes raw, never materializes the dictionary) with
  `TryGetPropertyValue` INTRODUCED a raw JSON-layer escape at a boundary that promised
  EthereumInteractionException. Any switch between serialize-style and dictionary-style
  access on untrusted JSON needs the boundary catch re-checked and a duplicate-member test
  (envelope AND nested object).
- Guard placement must be SYMMETRIC around every dependency interaction, or the guard just
  relocates the hole to the terminal element (the existing "epilogue unguarded" lesson, now
  proven for loops): pre-call/loop-head token checks cannot observe cancellation that fires
  during the LAST call — there is no next iteration — so resolution returned a stale SUCCESS
  to a cancelled caller. The complete pattern per dependency await: check BEFORE the call,
  check AFTER the await (before parsing), check PER ITEM when materializing a
  dependency-owned collection (never bare .ToList() — a hostile enumerator is unbounded
  synchronous work), and one final check BEFORE the success return. Test matrix must include
  the terminal element of every loop and the single-call paths (changed()=0, final
  timestamp), in BOTH cancellation modes — a test whose hostile hop forces a second
  iteration validates only the loop-head check and hides the terminal bug.
- State honestly what a token-based bound can never do: it cannot preempt synchronous
  blocking inside an injected implementation (method body before returning its task, or a
  collection's MoveNext). Don't paper over it with wrappers — scope the claim ("hard bound
  against hostile NODES via the async default client; in-process hostile CLIENT
  implementations need process isolation") in the knob's doc, and update it the moment a
  reviewer shows the gap. Fail-first discipline applies to review-round fixes too: prove the
  new tests red on the pre-fix source — and expect a pre-fix HANG (not a failure) when the
  old bug is an unbounded loop; run that proof with a short timeout and without the hanging
  test in the batch.
- A cancellation check inside a `foreach` body does NOT cover the enumeration boundary:
  `MoveNext(false)` and enumerator `Dispose()` execute without entering the body. If either
  cancels the caller, an empty-result/error branch can win first and misclassify genuine
  cancellation. Check the token once more immediately AFTER enumeration, before sorting,
  empty checks, or other classification. Pin it with an iterator that cancels then
  `yield break`s, so the body is provably never entered. (PR #122 round-4 follow-up.)
- Local post-operation gates are still bypassed when dependency code CANCELS and then
  THROWS (for example, enumerator `Dispose()` cancels the caller and throws before the
  post-foreach check). At an async trust boundary whose contract says caller cancellation
  propagates, put a caller-token-priority catch filter before domain/generic mappings and
  call `ct.ThrowIfCancellationRequested()`. Pin the cancel-then-throw shape; testing only
  cancel-then-return leaves this race open.
- Reflection into `Task.m_continuationObject` observes a transient implementation detail,
  not an atomic steady-state snapshot. A canceled `WaitAsync` source continuation may
  briefly coexist with the one permanent deduped fault observer after the caller-visible
  task completes; PR #122 CI saw 2 while stress iteration 60 reproduced it locally. Poll
  for bounded cleanup before asserting the permanent count, with a short timeout that
  still fails a real retained-continuation leak. Never weaken the final ≤1 invariant.
- A shared metadata type does not imply one timestamp precision policy. `created` and `updated`
  can require canonical whole seconds while a method-specific `versionTime` uses authenticated
  fractional precision as part of version identity. Applying one lossy converter to all three
  can make serialized resolution metadata select a different historical version when reused.
  Also, instant equality does not prove UTC normalization for `DateTimeOffset`: assert the
  resulting `Offset` explicitly, and reject zone-less input before the runtime can interpret it
  using the resolver host's local timezone. (PR #126 review round 2.)
- A depth probe must target the OLDEST real data its consumer can legitimately need, and
  must issue the SAME query shape the consumer issues. The #119 endpoint probe used a
  2020-era mainnet event found by sampling 10k-block windows — which skipped the registry's
  actual first events at block 7,049,729 (2019) — so it approved endpoints that could not
  resolve real 2019 DIDs; and it queried a 41-block range while resolution queries exactly
  one block, so providers with tight range caps were rejected that resolution would have
  served fine. Establish "earliest" from an indexed source (explorer ascending scan), not
  window sampling, verify it via the consumer's own call shape, and pin both the datum and
  the shape with invariant tests. (PR #129 review round 2, findings 1-2.)
- RPC/service URLs are credentials: userinfo, provider project keys in the path, query
  tokens. Any log line that includes a caller-supplied URL — including SUCCESS paths —
  is a credential-disclosure channel. Log a sanitized label (scheme + host + non-default
  port); for unparseable input log only its position (unparseable means unsanitizable);
  pin with sentinel-secret tests across every outcome shape. "The caller supplied it" does
  not make it safe to persist in logs. (PR #129 review round 2, finding 3.)
- Fail-first evidence must FAIL ON AN ASSERTION, quickly and deterministically. A test that
  wedges/OOMs against pre-fix code (a NonTerminatingList enumerated by unbounded pre-fix
  snapshotting "failed" only via ~45 s memory-pressure death) is not reproducible evidence
  and can hang the suite on bigger machines. Design the hostile double so the pre-fix
  outcome is a fast, clean failure (throw-on-first-access to prove "never touched"; a
  finite Max+N sequence to prove cap semantics); keep genuinely infinite adversaries out
  of in-process test runs. (PR #129 round 3, finding 5.)
- Before claiming "same request/query shape as <component>", diff against that component's
  ACTUAL request field-by-field — block range AND every topic position AND address. The
  probe claimed resolution's shape after matching only the block range; resolution also
  sends a topic0 signature OR-list, and a wildcard topic0 is a DIFFERENT request class
  providers may limit independently. Pin shape parity with a test that asserts the full
  filter, not the one field that motivated the claim. (PR #129 round 3, finding 4.)
- Caller-controlled map KEYS are the same log-injection/credential surface as values:
  CR/LF keys forge log lines, huge keys flood, URL-shaped keys carry secrets. Identify
  invalid entries by ordinal and valid ones by their canonical catalogue name; never echo
  the raw key. "It's just a dictionary key" is not a sanitization exemption. (PR #129
  round 3, finding 2.)
- An issue's acceptance criterion is the ISSUE OWNER's to amend: implement the honest
  subset, make the gap STRUCTURAL (a documented exclusion set + a partition invariant
  test that fails when an entry is silently in neither set), and propose the narrowing on
  the issue itself for sign-off with a follow-up issue — do not declare it narrowed in
  the PRD/README from the PR side. (PR #129 round 3, finding 3.)
- Resolver-side skew tolerance is leniency for READING, never permission to WRITE future
  time. did:webvh's Update algorithm requires the entry timestamp to be "the time the DID
  will be retrieved by a witness or resolver, or before" — so a writer needing whole-second
  identity must WAIT (bounded) for the next whole second to actually arrive, or fail
  honestly; it must not manufacture time ahead of the clock and justify it with the
  resolver's read-side tolerance. Corollary: a SHOULD-maximum ("no more than 5 minutes")
  is a ceiling on others' leniency, not a floor you may consume — a conforming resolver
  with a 30-second tolerance breaks every "margin under every conforming resolver" claim.
  (PR #132 review round 1, findings 1+3.)
- An operation that cannot take effect under the spec's invariants must fail with an honest
  retry contract, not return Success. Exempting Deactivate from the future-skew bound
  "fixed" a denial-of-revocation by emitting an entry conforming resolvers reject — false
  assurance, worse than the failure. When strict monotonicity + no-future-authoring make
  immediate append past a future head impossible, the truthful contract is: throw, tell the
  caller when retrying can work, and document the impossibility. (PR #132 round 1, finding 2.)
- Pin a changed numeric security constant with a case BETWEEN the old and new values; a
  rejection test beyond both (e.g. +6min against both a 5-min and 1-min budget) is green
  under a revert and pins nothing. And when the invariant is "authored X never exceeds
  observation time", assert exactly that against an injected deterministic clock — my
  adversarial agents and tests validated NetDid against NetDid's own resolver (which lacks
  the read-side MUST, #131), so a spec-violating writer passed its own suite. The oracle
  for a writer-conformance property is the spec's writer rule, not the library's reader.
  (PR #132 round 1, finding 4.)
- A per-delay timeout is not an aggregate deadline when UTC can stall or move backward: capture
  one monotonic start timestamp and spend one remaining budget across every retry. After any
  awaited timer, check monotonic elapsed BEFORE returning an otherwise eligible result — process
  suspension or thread starvation can make UTC reach the target only after the deadline. Define
  the boundary explicitly: eligible at exactly the limit may succeed; over-limit success and
  non-eligible-at-limit both fail. Tests must separate UTC from monotonic time and pin frozen,
  backward, cancellation, exact-boundary, and overslept-timer shapes. (PR #132 round 2.)
- A REBASE is a mechanical task, not a change to be re-proven from scratch. When a branch that
  already passed the full gate is rebased onto main, scale verification to what the merge could
  actually break: resolve the conflicts, build, run the AFFECTED test project(s), and regenerate
  any generated file both sides touched. Do not re-run the entire net-did-verify gate (full
  Release suite + all five samples + full vector replay) unless a conflict landed in shared
  runtime code. The user pinged "this was a simple request to fix a merge conflict and it's
  taking too damn long" — the third instance of the proportionality failure (issues #101, #112).
  Ceremony is justified by what the diff can break, and a conflict resolution in docs plus one
  generated report can break almost nothing.
- When a witness/controller proof is a W3C Data Integrity proof, DELEGATE verification to the
  DataIntegrityProofPipeline over the proof's COMPLETE wire configuration (capture RawJson at
  parse, re-emit verbatim on republish) — never hand-reconstruct a reduced proof from modeled
  fields. A reduced reconstruction (type/cryptosuite/vm/created/purpose/value only) silently
  drops signature-bound members (`id`/`expires`/`nonce`/extensions): a conforming proof with
  `expires` is rejected, republish corrupts it, and — the real hole — an attacker appends an
  UNSIGNED member and the truncated original still verifies. The pipeline strips the whole
  `proof` member before hashing the document, but that does NOT make singleton verification
  universally correct: a selected proof carrying `previousProof` is valid only with its complete
  same-version dependency closure present and verified. Supply that closure to the pipeline,
  charge every actual dependency verification to the resource ledger, and count only the selected
  configured witness as a vote. (PR #143 review rounds 2-3, F1/R3-F1.)
- A witness/threshold verifier over untrusted input needs a CPU bound, not just a byte-cap:
  `created` is signer-chosen so one key mints unlimited distinct valid proofs, and a <=1 MiB
  file holds thousands. Bound it with ONE resolution-local session shared across every validation
  pass in that resolution (including historical prefix + deactivation tail): index the file once,
  key semantic identity by JCS of the COMPLETE proof object, bind every indexed proof to one filed
  versionId, memoize verdicts, and keep one remaining-work ledger. A crypto budget alone is not a
  total-work bound: avoid entry×suffix rescans with descending per-signer cursors, build configured
  signer membership once for O(1) proof filtering, check a repeated-policy reference cache BEFORE
  revalidating its full witness list, materialize only selected dependency nodes (never scan a whole
  version bucket per candidate), check cancellation around bounded JSON/JCS work and within every
  library-owned loop, and stop when each distinct policy threshold is met. (PR #143 review rounds
  2-3, F5/R3-F2/R3-F4 and adversarial follow-up.)
- A Data Integrity pipeline's per-proof result can be locally true while the overall proof set is
  false because that proof's `previousProof` ancestor failed. Never memoize raw individual true
  results from a failed aggregate. Cache the candidate false; cache closure members true only when
  the entire closure succeeds. Otherwise a later policy can consume a poisoned intermediate verdict
  and accept a chain with an invalid or expired root. (PR #143 round-3 adversarial follow-up.)
- Canonicalization is an untrusted-input boundary too. Syntactically valid JSON can be outside JCS's
  numeric data model (for example `1e400`); convert that proof to an invalid candidate instead of
  letting canonicalization escape resolution as `notFound` or contaminate optional historical-tail
  isolation. Normalize public parser edge states such as undefined/disposed `JsonElement` to the
  documented exception type. (PR #143 round-3 adversarial follow-up.)
- "Consume whenever supplied" beats "consume only alongside a new batch": a parse-and-throw guard
  nested under `if (newProofs.Count > 0)` lets garbage/legacy `CurrentWitnessContent` pass silently
  when the caller sends no new proofs — the exact silent-ignore class the fix claimed to close.
  Hoist supplied-input validation above the batch check. And a merge that REPLACES a version's
  aggregate breaks incremental collection (republish-as-approvals-arrive): APPEND + dedupe by JCS
  of the complete proof object, never by raw-text provenance or only the modeled subset. Otherwise
  parsed-vs-programmatic copies grow the artifact, while modeled-only identity collapses distinct
  signed extensions. (PR #143 review rounds 2-3, F2+F4/R3-F3.)
- A public API that accepts externally produced signed JSON needs one authoritative representation.
  Do not make a raw-JSON field publicly settable beside modeled authorization fields: a caller can
  claim configured signer B in the model while the raw signature names A. Expose a strict public
  parser/factory that rejects duplicate members, derives every modeled field from those same bytes,
  and retains the complete object behind an internal setter. Keep the simple object-initializer path
  for the library's modeled proof shape. (PR #143 review round 3, R3-F5.)

- After launching worktree-isolated agents, check `git ls-remote origin` for EVERY ref, not only
  `main`. During the issue #131 review, `origin/<issue-branch>` received an "update by push" in the
  same second the two agents launched, even though both prompts forbade pushing. `main`, the tags
  and the PRs were untouched, and the pushed SHA equalled local HEAD, so nothing was lost. The cause
  was not determined. Do not assume an issue branch is still unpublished when deciding PR timing or
  when rewriting history. Never force-push to "undo" it without the user. (Issue #131.)
- When documenting an outcome split by thresholds, derive each region from the code's actual
  predicate, then check both ends of every region. The #131 docs said a head "less than 5 minutes
  ahead" keeps the authoring `ArgumentException`, but the authoring wait compares
  `trunc(head) + 1s` against a 2-second budget. A head up to about 1 s ahead therefore SUCCEEDS,
  and a head exactly 5 minutes ahead still gets `ArgumentException`. Headline numbers ("2 s",
  "5 min") are not the predicate. (Issue #131 adversarial review.)
- "Catch the JSON-access set" applies to the PARSE call too, not only to later element access,
  whenever duplicate rejection is on. With `AllowDuplicateProperties = false`, `JsonDocument.Parse`
  decodes every member NAME to compare it, so an unpaired surrogate escape in a name
  (`"\uD800":1`) throws `InvalidOperationException` from `Parse` itself. A `catch (JsonException)`
  around the parse let it fall through to `notFound` in did:webvh and leak from the public
  `DidDocumentSerializer.Deserialize`. In a VALUE the same escape parses fine and fails only on
  `GetString`, so value-position tests stay green and hide the name-position gap. When adding a
  duplicate-rejecting parse, test a lone surrogate in a member name at the root AND nested, plus a
  lone LOW surrogate (`\uDC00`), which goes through a different decode path. Two more gaps the
  adversarial pass found in the same fix: (1) a VALUE that the typed model never reads (an unknown
  `publicKeyJwk` member) is decoded lazily, so it first failed during hashing, outside the boundary.
  Decode every string once at the parse boundary instead of relying on downstream readers. (2)
  Each input FORM has its own failure: an escaped surrogate gives `InvalidOperationException`, a
  raw one in a .NET string gives `ArgumentException` (UTF-8 transcoding), and WTF-8 bytes in a span
  are not checked at all for names that are never decoded. Test all three forms. (Issue #145.)
- When an adversarial pass finds PRE-EXISTING defects of the same class as the issue (same kind
  of wrong error or escaped exception, even in another subsystem), the user wants them FIXED in
  the same issue and PR, not filed as follow-ups. On issue #145 I proposed filing the three
  out-of-scope findings (did:ethr RPC member access, witness-authoring JCS failure, Core JWK and
  extension values); the user said "fix them as part of this issue". Default: present those
  findings with a plan to fix them in-branch (plan approval still applies). Offer separate issues
  only for a genuinely different defect class. (Issue #145.)
- The read-side "undecodable text" class has a WRITE-side mirror image. `Utf8JsonWriter`,
  `JsonSerializer` and `Encoding.UTF8` all replace an unpaired UTF-16 surrogate with U+FFFD and
  raise no error. Any authoring path that publishes caller text therefore reports success while
  publishing different bytes; did:peer:4 even hashed the altered bytes into the DID while returning
  the original document. When hardening a parse boundary against malformed text, also audit every
  writer that emits caller strings (JSON writers, `Encoding.UTF8.GetBytes`). Check where the string
  is written, so the check sees exactly what is published (TOCTOU-proof), and pin a
  surrogate-pair positive control so the check cannot deny valid text. Separately, `JsonObject`
  builds its member dictionary lazily and `JsonValue` decodes strings lazily, so an RPC client must
  force both at its boundary or the first indexer leaks a raw exception. (Issue #145 rounds 3-4.)
- Unrequested pushes of the issue branch recurred on issue #145 (see the #131 entry):
  `origin/fix/issue-145-surrogate-member-name` got "update by push" entries to my local HEAD at
  10:07 (during an adversarial-agent run), 10:37 and 10:38. The last two happened with NO agent
  running, 7 s to 2 min after a CLI commit. So "the review agent pushed" is NOT established. The
  repo config shows VS Code Git integration (`branch.*.vscode-merge-base`), so editor-side Git
  sync or a manual Sync are plausible causes. `main` and tags were untouched and nothing was lost.
  Rules: check `git ls-remote` for every ref before deciding PR timing; report the push to the
  user with its timestamps; never force-push; and do not attribute the cause without evidence.
  (Issue #145.)
- A writer guarantee has to cover OPAQUE values too, not only modeled strings. Round 4 checked
  every string and dictionary key the serializer wrote, but `JsonElement.WriteTo` emits the
  caller's element as-is, and `Utf8JsonWriter` turns ill-formed UTF-8 inside it into U+FFFD. A
  maintainer reproduced it with a byte-parsed WTF-8 element. When claiming "never publishes altered
  text", list every value KIND the writer emits (strings, keys, `JsonElement`s, `ToString()` of
  arbitrary objects) and test each with byte-level hostile input. Separately, a shape rule added
  only to the READER (no nested `serviceEndpoint` sets) creates "Create succeeds, Resolve fails".
  Put the rule in the model's factory so producers cannot build what readers reject, and make
  the factory snapshot its input so the validated value cannot change. (PR #149 review round 1.)
- A validation walk over CALLER-controlled structure must not recurse per nesting level. The
  writer-side `RequireDecodable` was recursive, so a deeply nested caller `JsonElement`
  (`JsonDocumentOptions.MaxDepth` lets a caller build any depth) turned a catchable writer-depth
  `JsonException` into an uncatchable stack overflow that aborted the process. Reader-side inputs
  were safe only because of the default MaxDepth of 64. Use an explicit stack. Test on a thread with
  a fixed small `maxStackSize`, and prove the pre-fix crash in an isolated process (exit 134). Also,
  "copy once" is not a snapshot if the copy is exposed: `ToArray()` stored as an
  `IReadOnlyList<T>` can be cast back to `T[]` and written, and `ToArray()` hands a hostile
  `ICollection<T>.CopyTo` the destination array. Fill your own list by enumeration and expose
  `AsReadOnly()`. (PR #149 final pass on review round 1.)
- Never reach for `git stash` to set up a fail-first proof, even for one file. On issue #145 I ran
  `git stash push <file>` by reflex and moved my uncommitted fix out of the working tree; it was
  caught and popped at once. The sanctioned sequence is: commit the fix, mutate the committed file
  (sed or python), run, restore with `git checkout <file>`, and confirm `git diff --stat` is empty.
  (Issue #145, final-pass F5.)
- FIX every defect you find; never park it as "noted", "out of scope", "pre-existing", or "a
  follow-up issue". On issue #145 / PR #149 I kept moving findings into separate issues or
  "reported, not fixed" notes: first the three follow-ups, then invisible format characters in
  DID URLs and duplicate service ids. The user had already said to fix same-class findings in the
  issue, then said to fix the follow-ups here, and finally: "fix any issues you encounter rather
  than just filing them for later. don't be an idiot". The rule: every confirmed defect found
  while working on a branch is fixed on that branch, whatever its class or age, with fail-first
  tests and the usual gates. A finding is deferred only if the user explicitly says so.
  (PR #149, 2026-10-28.)
- When a fix adds producer-side validation, tests that used the producer to PLANT hostile input
  start failing for the wrong reason. On issue #145 the did:ethr Update guard (refuse `did/svc/`
  values the resolver would drop) broke `BrickProbeTests`, which wrote junk endpoints through
  `UpdateAsync` to prove resolution survives them. Do not weaken the guard or the probe. Plant the
  input through the raw wire path another tool could use (a signed `setAttribute` sent to the
  emulator), so the probe still tests what is on-chain, not what NetDid allows itself to write.
  (Issue #145, final pass.)
- An ORDERING claim ("fails before any signature is produced") needs a test that observes the
  order, not just the exception type. The did:webvh did.json collision test asserted
  `ArgumentException`, which the pre-fix code also threw, after signing. Wrap the signer in a
  call-counting `ISigner` and assert zero calls; prove it red by reverting only the reordered file.
  (Issue #145, final pass.)
- Never normalize an id by PREFIXING the DID (`did + "#" + fragment`) inside a loop. A did:peer
  DID embeds its whole document, so the DID length grows with the attacker's input, and any
  per-element O(DID length) work is quadratic: on issue #145 duplicate detection allocated 7 GB
  for one 446 KB did:peer:2. Compare in the relative form ("#x"), check ownership with an
  ordinal `StartsWith(did)` bounded by the id's own length, build any comparison target once,
  and pin it with a `GC.GetAllocatedBytesForCurrentThread()` bound on a long-DID document.
  (Issue #145, adversarial pass on the final pass.)
- Before NARROWING a grammar to "what the spec allows", read every section the governing rule
  points to, in full. On PR #149 I enforced "VM ids are DID URLs (§5.2)" using only absolute DID
  URLs and `#fragment`, but §5.2 points to all of §3.2, and §3.2.2 says relative DID URLs "MAY
  contain relative path components, query parameters, and fragment identifiers", resolved by
  RFC 3986 §5 against the DID. The reviewer caught the interoperability regression (`/keys/1`,
  `keys/1#k`, `?versionId=1#key-1` rejected). A stricter check is a breaking change for every
  conforming document it rejects: list the spec's positive forms as control tests first.
  (PR #149 review round 2.)
- When an operation ENCODES caller input and also RETURNS a document, return the decoded
  encoding, not a second build from the caller's objects. did:peer:2 Create encoded `Services`
  by enumeration and built its document by indexer, so a list whose two reads differ minted a
  DID that resolves to `invalidDid` while Create reported a valid document; did:peer:4 Create
  re-read `InputDocument` the same way. Returning `Resolve(encodedDid)` makes encoding,
  validation and the result one representation by construction. (PR #149 review round 2.)
- `git diff --check` only sees uncommitted changes. Before a PR, also run
  `git diff origin/main...HEAD --check`; two blank lines at EOF reached the reviewer because the
  gate ran only the working-tree check. (PR #149 review round 2; now in `net-did-verify`.)
- When adding a resolution selector, distinguish absent and empty values for every option in the
  cache key. Check capability before using a cached result, and replay historical fixtures through
  the existing selector as well as the new one. Include a warm-cache test and verify that an
  unsupported selector never returns the current document. (PR #162 review round 1.)
- When extending DID URL duplicate checks, review every query name the dereferencer consumes
  and test encoded aliases. Update API listings and migration notes whenever resolver support
  depends on a new public member that decorators need to forward. (PR #162 review round 2.)
