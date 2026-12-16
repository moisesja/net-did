using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using DataProofsDotnet;
using DataProofsDotnet.DataIntegrity;
using NetDid.Core;
using NetDid.Core.Exceptions;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Core.Serialization;
using NetDid.Method.WebVh.Model;

namespace NetDid.Method.WebVh;

/// <summary>
/// Implementation of the did:webvh DID method (did:web + Verifiable History).
/// Supports full CRUD: Create, Resolve, Update, Deactivate.
/// </summary>
public sealed class DidWebVhMethod : DidMethodBase
{
    /// <summary>
    /// Default maximum controller proofs verified per log entry. This is a resolver resource
    /// policy, not a did:webvh conformance limit.
    /// </summary>
    public const int DefaultMaxControllerProofsPerEntry =
        LogChainValidator.DefaultMaxControllerProofsPerEntry;

    /// <summary>
    /// Default maximum witness-proof Data Integrity verifications per resolution. Like the
    /// controller-proof cap, this is a resolver resource policy: the witness-file byte cap
    /// alone is not a CPU cap, because one witness key can mint unlimited distinct proofs.
    /// </summary>
    public const int DefaultMaxWitnessProofVerifications =
        WitnessValidator.DefaultMaxProofVerifications;

    private readonly IWebVhHttpClient _httpClient;
    private readonly EddsaJcs2022Cryptosuite _suite;
    private readonly LogChainValidator _chainValidator;
    private readonly WitnessValidator _witnessValidator;
    private readonly ILogger<DidWebVhMethod> _logger;

    // Clock seam: versionTime stamping, the bounded same-second wait, and the resolver's
    // current time for the read-side future-skew bound (issue #131) all read time from here,
    // so tests can pin exact whole-second and tolerance boundaries deterministically.
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    internal const string MethodVersion = "did:webvh:1.0";

    /// <summary>
    /// Creates a did:webvh method using <see cref="DefaultMaxControllerProofsPerEntry"/> and
    /// <see cref="DefaultMaxWitnessProofVerifications"/>.
    /// </summary>
    public DidWebVhMethod(IWebVhHttpClient httpClient, ILogger<DidWebVhMethod>? logger = null)
        : this(httpClient, logger, DefaultMaxControllerProofsPerEntry)
    {
    }

    /// <summary>Creates a did:webvh method with a caller-specified controller-proof budget.</summary>
    /// <param name="httpClient">Client used to fetch did:webvh artifacts.</param>
    /// <param name="logger">Optional resolver logger.</param>
    /// <param name="maxControllerProofsPerEntry">
    /// Maximum controller proofs verified per log entry. Must be at least one. Raising this value
    /// increases the canonicalization and signature-verification work an untrusted log can cause.
    /// </param>
    public DidWebVhMethod(
        IWebVhHttpClient httpClient,
        ILogger<DidWebVhMethod>? logger,
        int maxControllerProofsPerEntry)
        : this(httpClient, logger, maxControllerProofsPerEntry, DefaultMaxWitnessProofVerifications)
    {
    }

    /// <summary>
    /// Creates a did:webvh method with caller-specified controller-proof and witness-proof
    /// verification budgets.
    /// </summary>
    /// <param name="httpClient">Client used to fetch did:webvh artifacts.</param>
    /// <param name="logger">Optional resolver logger.</param>
    /// <param name="maxControllerProofsPerEntry">
    /// Maximum controller proofs verified per log entry. Must be at least one. Raising this value
    /// increases the canonicalization and signature-verification work an untrusted log can cause.
    /// </param>
    /// <param name="maxWitnessProofVerifications">
    /// Maximum witness-proof signature verifications per resolution. Must be at least one.
    /// Validation fails closed (<c>witnessValidationFailed</c>) when a witness file demands more.
    /// </param>
    public DidWebVhMethod(
        IWebVhHttpClient httpClient,
        ILogger<DidWebVhMethod>? logger,
        int maxControllerProofsPerEntry,
        int maxWitnessProofVerifications)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxControllerProofsPerEntry, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maxWitnessProofVerifications, 1);

        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _suite = new EddsaJcs2022Cryptosuite();
        _chainValidator = new LogChainValidator(maxControllerProofsPerEntry);
        _witnessValidator = new WitnessValidator(maxWitnessProofVerifications);
        _logger = logger ?? NullLogger<DidWebVhMethod>.Instance;
    }

    /// <summary>
    /// Signs the log entry (serialized without its <c>proof</c>) with the conformant
    /// <c>eddsa-jcs-2022</c> cryptosuite from DataProofsDotnet and returns the wire proof.
    /// The verificationMethod is the signer's own <c>did:key</c> (DID==fragment); the
    /// <c>created</c> timestamp is a verbatim string carried through to the wire so the hashed
    /// proof configuration is byte-identical on verification.
    /// </summary>
    /// <remarks>
    /// <c>signerMultibase</c> is the signer's <see cref="ISigner.MultibasePublicKey"/>, read once by the
    /// operation and used for everything the entry says about the key. The getter is caller code:
    /// reading it again here could name one key in the entry and verify under another.
    /// </remarks>
    private async Task<DataIntegrityProofValue> CreateProofValueAsync(
        string entryJsonWithoutProof, ISigner signer, string signerMultibase, DateTimeOffset versionTime,
        CancellationToken ct)
    {
        // Create, Update and Deactivate all sign here. Honour cancellation before the signer runs,
        // so a cancelled write fails the same way whether or not the caller's ISigner checks the
        // token itself (NetCrypto 2.0's signers do; a custom or remote signer may not).
        ct.ThrowIfCancellationRequested();

        var verificationMethod = $"did:key:{signerMultibase}#{signerMultibase}";
        var created = WebVhTimestamp.Format(versionTime);

        var proofOptions = new DataIntegrityProof
        {
            Cryptosuite = EddsaJcs2022Cryptosuite.CryptosuiteName,
            VerificationMethod = verificationMethod,
            Created = created,
            ProofPurpose = "assertionMethod",
        };

        // The write already checked this key is an Ed25519 Multikey, so decoding cannot fail.
        var keyMaterial = PublicKeyMaterial.FromMultikey(signerMultibase);

        using var document = JsonDocument.Parse(entryJsonWithoutProof);
        DataIntegrityProof proof;
        try
        {
            proof = await _suite.CreateProofAsync(
                document.RootElement, proofOptions, new SnapshotSigner(signer, signerMultibase, keyMaterial.KeyBytes, ct), ct);
            // A token cancelled while a signer that ignores it was signing: the write returns no log
            // (PR #167 review). Nothing after this point awaits or runs caller code.
            ct.ThrowIfCancellationRequested();
        }
        catch (ProofGenerationException ex)
        {
            // The entry and options are ours, so this is the signer's output, for example a
            // signature that is not 64 bytes. Report it like a signature that does not verify.
            throw new CryptoVerificationException(
                $"The signer did not produce a valid proof ({ex.Message}). Nothing was produced.", ex);
        }

        // The ISigner seam is caller-supplied (HSM, KMS, remote service, third-party key store).
        // Verify the proof under the key the entry names before publishing it, as resolution
        // will: a signer that signs with a different key than it advertises would otherwise
        // produce a "successful" write whose log no resolver accepts. did:ethr makes the same
        // check by recovering the signer's address (TransactionPipeline).
        var check = _suite.VerifyProof(document.RootElement, proof, keyMaterial);
        if (!check.Verified)
            throw new CryptoVerificationException(
                "The signer's proof does not verify under the key it advertises " +
                $"({verificationMethod}). Nothing was produced.");

        // Echo the proof config the suite actually signed (it returns the options with the
        // proofValue filled in) so the wire DTO can't drift from the signed bytes.
        return new DataIntegrityProofValue
        {
            Type = proof.Type,
            Cryptosuite = proof.Cryptosuite!,
            VerificationMethod = proof.VerificationMethod!,
            Created = proof.Created!,
            ProofPurpose = proof.ProofPurpose!,
            ProofValue = proof.ProofValue!,
        };
    }

    /// <summary>
    /// The caller's signer as the cryptosuite sees it. The key it reports is the value the write
    /// read once and checked, so the suite never calls the caller's getters again. A missing signing
    /// task or signature is reported as a signer fault instead of being dereferenced by the suite.
    /// The write's token is checked immediately before the caller's signer runs: the write checks it
    /// earlier too, but a token cancelled during proof preparation must not reach a signer that
    /// ignores it (PR #167 review). The token the suite passes is checked as well.
    /// </summary>
    internal sealed class SnapshotSigner(
        ISigner inner, string multibase, ReadOnlyMemory<byte> publicKey, CancellationToken writeToken) : ISigner
    {
        public KeyType KeyType => KeyType.Ed25519;
        public ReadOnlyMemory<byte> PublicKey => publicKey;
        public string MultibasePublicKey => multibase;

        public async Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
        {
            writeToken.ThrowIfCancellationRequested();
            ct.ThrowIfCancellationRequested();
            var pending = inner.SignAsync(data, ct)
                ?? throw new CryptoVerificationException("The signer returned no signing task. Nothing was produced.");
            return await pending
                ?? throw new CryptoVerificationException("The signer returned no signature. Nothing was produced.");
        }
    }

    public override string MethodName => "webvh";

    public override DidMethodCapabilities Capabilities =>
        DidMethodCapabilities.Create |
        DidMethodCapabilities.Resolve |
        DidMethodCapabilities.Update |
        DidMethodCapabilities.Deactivate |
        DidMethodCapabilities.ServiceEndpoints |
        DidMethodCapabilities.History |
        DidMethodCapabilities.VersionNumber;

    /// <summary>
    /// did:webvh requires an Ed25519 update key (see <see cref="DidWebVhCreateOptions.UpdateKey"/>).
    /// Other key types may appear in the DID Document as additional verification methods,
    /// but only Ed25519 is accepted as the controlling update key.
    /// </summary>
    public override IReadOnlyList<KeyType> SupportedKeyTypes { get; } = [KeyType.Ed25519];

    protected override async Task<DidCreateResult> CreateCoreAsync(
        DidCreateOptions options, CancellationToken ct)
    {
        if (options is not DidWebVhCreateOptions createOptions)
            throw new ArgumentException($"Options must be {nameof(DidWebVhCreateOptions)}.", nameof(options));

        if (createOptions.UpdateKey.KeyType != KeyType.Ed25519)
            throw new ArgumentException("did:webvh requires an Ed25519 update key.");

        // Read the update key once: the document's verification method, the genesis updateKeys and
        // the proof all name this value, and it is checked before anything is signed.
        var updateKeyMultibase = createOptions.UpdateKey.MultibasePublicKey;
        RequireEd25519UpdateKey(updateKeyMultibase);

        // Snapshot the caller's witness proofs once at the trust boundary, before any await: a
        // hostile IReadOnlyList can present different contents per enumeration, publishing an
        // artifact that differs from what was inspected (issue #135 review round 2, finding 3).
        var witnessProofs = SnapshotWitnessProofs(
            createOptions.WitnessProofs, nameof(createOptions.WitnessProofs), ct);

        // Step 1: Validate the deployment location before computing the SCID. Canonicalize
        // the encoded port separator before it becomes part of the signed identifier.
        createOptions = createOptions with
        {
            Domain = DidUrlMapper.NormalizeCreateDomain(createOptions.Domain, createOptions.Path)
        };
        var didTemplate = BuildDidTemplate(createOptions.Domain, createOptions.Path,
            ScidGenerator.SafePlaceholder);

        // Step 2: Build the DID Document with safe placeholder
        var docTemplate = BuildDocumentTemplate(didTemplate, createOptions, updateKeyMultibase);

        // Step 3: Build the genesis log entry with safe placeholder
        var genesisParams = BuildGenesisParameters(createOptions, updateKeyMultibase, ScidGenerator.SafePlaceholder);
        RequireValidWitnessPolicy(genesisParams.Witness, nameof(options));
        if (genesisParams.Watchers is { } genesisWatchers)
            LogChainValidator.ValidateWatchers(genesisWatchers, 1);
        var genesisEntry = new LogEntry
        {
            VersionId = ScidGenerator.SafePlaceholder,
            VersionTime = WebVhTimestamp.TruncateToWholeSecond(Clock.GetUtcNow()),
            Parameters = genesisParams,
            State = docTemplate
        };

        // Step 4: Serialize, then swap safe placeholder to spec-level {SCID} for SCID computation
        var entryJsonWithSafePlaceholder = LogEntrySerializer.SerializeWithoutProof(genesisEntry);
        var entryJsonWithPlaceholders = entryJsonWithSafePlaceholder.Replace(
            ScidGenerator.SafePlaceholder, ScidGenerator.Placeholder);

        // Step 5: Compute SCID from JSON with {SCID} placeholders (per spec)
        var scid = ScidGenerator.ComputeScid(entryJsonWithPlaceholders);

        // Step 6: Replace all {SCID} placeholders. At this stage versionId is the SCID itself,
        // which is the predecessor value used to calculate the genesis entry hash.
        var entryJsonWithScid = ScidGenerator.ReplacePlaceholders(entryJsonWithPlaceholders, scid);

        // Step 7: Calculate the distinct genesis entry hash, then publish 1-<entryHash>.
        var genesisEntryForHashing = LogEntrySerializer.DeserializeEntry(entryJsonWithScid);
        var entryHash = ScidGenerator.ComputeEntryHash(entryJsonWithScid);
        var finalEntry = genesisEntryForHashing with { VersionId = $"1-{entryHash}" };

        // Build the final DID string and the parallel did:web document BEFORE signing: a document
        // whose did:web projection is invalid (e.g. two services that collapse to one id there)
        // must fail before any signature is produced (issue #145).
        var did = didTemplate.Replace(ScidGenerator.SafePlaceholder, scid);
        _ = DidUrlMapper.MapToLogUrl(did);
        var didValue = new Did(did);
        var didJsonContent = Encoding.UTF8.GetString(DidWebCompatibility.GenerateDidJson(did, finalEntry.State));

        // Step 8: Sign with Data Integrity Proof
        var proofJson = LogEntrySerializer.SerializeWithoutProof(finalEntry);
        var proofValue = await CreateProofValueAsync(
            proofJson, createOptions.UpdateKey, updateKeyMultibase, finalEntry.VersionTime, ct);

        finalEntry = finalEntry with { Proof = [proofValue] };

        // Generate artifacts (as UTF-8 strings for consumer convenience)
        var logContent = Encoding.UTF8.GetString(LogEntrySerializer.ToJsonLines([finalEntry]));

        var artifacts = new Dictionary<string, object>
        {
            [DidWebVhArtifacts.DidJsonl] = logContent,
            [DidWebVhArtifacts.DidJson] = didJsonContent
        };

        if (witnessProofs is { Count: > 0 })
        {
            var merged = WitnessValidator.MergeWitnessProofs(null, witnessProofs);
            artifacts[DidWebVhArtifacts.DidWitnessJson] = Encoding.UTF8.GetString(WitnessValidator.SerializeWitnessFile(merged));
        }

        return new DidCreateResult
        {
            Did = didValue,
            DidDocument = finalEntry.State,
            Metadata = new DidDocumentMetadata
            {
                Created = finalEntry.VersionTime,
                Updated = finalEntry.VersionTime,
                VersionId = finalEntry.VersionId,
                VersionTime = finalEntry.VersionTime,
                Scid = scid,
                VersionNumber = finalEntry.VersionNumber
            },
            Artifacts = artifacts
        };
    }

    protected override async Task<DidResolutionResult> ResolveCoreAsync(
        string did, DidResolutionOptions? options, CancellationToken ct)
    {
        var loggedDid = FormatDidForLog(did);
        try
        {
            Uri logUrl;
            try
            {
                logUrl = DidUrlMapper.MapToLogUrl(did);
            }
            catch (Exception ex) when (ex is ArgumentException or UriFormatException)
            {
                // ResolveAsync has already checked the DID Core character set. Log the
                // original encoded identifier with a bounded size and a library-owned reason.
                _logger.LogWarning("Invalid did:webvh identifier {Did}. {Reason}",
                    loggedDid, DidUrlMapper.GetSafeRejectionReason(ex));
                return DidResolutionResult.InvalidDid(did);
            }

            if (options is { VersionId: not null, VersionTime: not null }
                || (options?.VersionNumber is { } versionNumber
                    && (versionNumber <= 0 || options.VersionId is not null || options.VersionTime is not null)))
            {
                return DidResolutionResult.InvalidOptions(did);
            }

            _logger.LogDebug("Resolving {Did} from {Url}", loggedDid, logUrl);

            // Fetch the log
            var logContent = await _httpClient.FetchDidLogAsync(logUrl, ct);
            if (logContent is null || logContent.Length == 0)
                return DidResolutionResult.NotFound(did);

            // Parse entries. A syntactically valid fetched log with a spec-invalid value
            // (for example a malformed timestamp or removed v1.0 parameter) is an invalid
            // DID log, not evidence that the DID was absent.
            IReadOnlyList<LogEntry> entries;
            try
            {
                entries = LogEntrySerializer.ParseJsonLines(logContent);
            }
            catch (FormatException ex)
            {
                _logger.LogWarning(ex, "DID log contains invalid did:webvh data for {Did}", loggedDid);
                return new DidResolutionResult
                {
                    DidDocument = null,
                    ResolutionMetadata = new DidResolutionMetadata
                    {
                        Error = "invalidDidLog"
                    }
                };
            }

            if (entries.Count == 0)
                return DidResolutionResult.NotFound(did);

            // The requested version must validate independently of any later metadata.
            var targetIndex = FindTargetIndex(entries, options);
            if (targetIndex < 0)
                return DidResolutionResult.NotFound(did);

            // The resolver's current time for the future-skew bound (issue #131), observed once
            // after the fetch so the selected-prefix and metadata-tail passes below judge
            // "the future" identically.
            var now = Clock.GetUtcNow();

            // Validate the chain up to the target version
            var perEntryParams = await _chainValidator.ValidateChainWithPerEntryParamsAsync(
                entries, targetIndex + 1, now, ct);
            var effectiveParams = perEntryParams[^1];

            var targetEntry = entries[targetIndex];

            // Verify the resolved document's id matches the requested DID
            if (targetEntry.State.Id.Value != did)
            {
                return new DidResolutionResult
                {
                    DidDocument = null,
                    ResolutionMetadata = new DidResolutionMetadata
                    {
                        Error = "invalidDidLog"
                    }
                };
            }

            // Bind the DID's self-certifying SCID to the genesis entry. State.Id above is an
            // attacker-controllable document field; the SCID in the DID string is the hash of
            // the genesis and is did:webvh's actual root of trust. entries[0].Parameters.Scid
            // has already been proven equal to the recomputed genesis hash by chain validation,
            // so this comparison rejects a self-consistent-but-unrelated genesis served for the
            // requested DID — the impersonation that defeats self-certification. See issue #82.
            var scid = entries[0].Parameters.Scid;
            if (DidUrlMapper.ExtractScid(did) != scid)
            {
                return new DidResolutionResult
                {
                    DidDocument = null,
                    ResolutionMetadata = new DidResolutionMetadata
                    {
                        Error = "invalidDidLog"
                    }
                };
            }

            var isDeactivated = effectiveParams.Deactivated == true;
            if (!isDeactivated && targetIndex < entries.Count - 1)
            {
                // Proofs from later versions count only on the same controller-validated chain.
                var failedVersion = await _chainValidator.ExtendValidPrefixAsync(entries, did, now, perEntryParams, ct);
                if (failedVersion is not null)
                    _logger.LogDebug("Later log entry {Version} for {Did} failed controller validation.",
                        failedVersion, loggedDid);
            }

            // Validate witnesses for every governed entry. Genesis and the first activation
            // use the policy they declare; after activation, the prior effective policy governs
            // the transition. In particular, an entry cannot disable or replace the requirement
            // that authorizes that entry itself.
            WitnessValidator.VerificationSession? witnessSession = null;
            if (WitnessValidator.RequiresWitness(perEntryParams, targetIndex, ct))
            {
                witnessSession = await FetchWitnessSessionAsync(did, ct);
                if (witnessSession is null || !await ValidateSelectedWitnessesAsync(
                        witnessSession, entries, targetIndex, perEntryParams, ct))
                {
                    return new DidResolutionResult
                    {
                        DidDocument = null,
                        ResolutionMetadata = new DidResolutionMetadata
                        {
                            Error = "witnessValidationFailed"
                        }
                    };
                }
            }

            var lastValidIndex = targetIndex;
            if (targetIndex < perEntryParams.Count - 1)
            {
                lastValidIndex = await FindLastValidMetadataIndexAsync(
                    did, entries, targetIndex, perEntryParams, witnessSession, ct);
            }

            var currentParameters = perEntryParams[lastValidIndex];

            IReadOnlyDictionary<string, object>? artifacts = null;
            if (options?.IncludeLog == true)
            {
                var resolvesLatest = targetIndex == entries.Count - 1;
                IReadOnlyList<LogEntry> exposedEntries = resolvesLatest
                    ? entries
                    : entries.Take(targetIndex + 1).ToList().AsReadOnly();
                var exposedJsonl = resolvesLatest
                    ? LogEntrySerializer.DecodeUtf8(logContent)
                    : GetRawJsonLinesPrefix(logContent, targetIndex + 1);

                artifacts = new ReadOnlyDictionary<string, object>(
                    new Dictionary<string, object>
                    {
                        [DidWebVhArtifacts.DidJsonl] = exposedJsonl,
                        [DidWebVhArtifacts.LogEntries] = exposedEntries
                    });
            }

            var resolvedDocument = isDeactivated
                ? null
                : ImplicitWebVhServices.Materialize(did, targetEntry.State);

            return new DidResolutionResult
            {
                DidDocument = resolvedDocument,
                ResolutionMetadata = new DidResolutionMetadata
                {
                    ContentType = DidContentTypes.JsonLd
                },
                DocumentMetadata = new DidDocumentMetadata
                {
                    Created = entries[0].VersionTime,
                    Updated = targetEntry.VersionTime,
                    VersionId = targetEntry.VersionId,
                    VersionTime = targetEntry.VersionTime,
                    Scid = scid,
                    VersionNumber = targetEntry.VersionNumber,
                    Deactivated = currentParameters.Deactivated == true ? true : null,
                    Watchers = currentParameters.Watchers is { Count: > 0 } watchers
                        ? Array.AsReadOnly(watchers.ToArray())
                        : Array.Empty<string>(),
                    Ttl = (effectiveParams.Ttl ?? 3600).ToString(CultureInfo.InvariantCulture),
                    Portable = effectiveParams.Portable ?? false,
                    Witness = ProjectWitnessMetadata(currentParameters.Witness)
                },
                Artifacts = artifacts
            };
        }
        // Caller-initiated cancellation is not a resolution failure — propagate it. The
        // ct.IsCancellationRequested filter keeps an HttpClient.Timeout-driven
        // TaskCanceledException (caller token not cancelled) normalizing to notFound below.
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Core.Exceptions.LogChainValidationException ex)
        {
            _logger.LogWarning(ex, "Chain validation failed for {Did}", loggedDid);
            return new DidResolutionResult
            {
                DidDocument = null,
                ResolutionMetadata = new DidResolutionMetadata
                {
                    Error = "invalidDidLog"
                }
            };
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Resolution failed for {Did}", loggedDid);
            return DidResolutionResult.NotFound(did);
        }
    }

    private static string FormatDidForLog(string did)
    {
        const int maxLength = 256;
        const string ellipsis = "...";
        return did.Length <= maxLength ? did : did[..(maxLength - ellipsis.Length)] + ellipsis;
    }

    private async Task<bool> ValidateSelectedWitnessesAsync(
        WitnessValidator.VerificationSession session, IReadOnlyList<LogEntry> entries, int selectedIndex,
        IReadOnlyList<LogEntryParameters> validatedParameters, CancellationToken ct)
    {
        // A successful local proof check establishes the selection before optional later work.
        // Local attempts still count against the shared budget when later evidence is needed.
        if (await _witnessValidator.ValidateAllWitnessesAsync(
                session, entries, selectedIndex, validatedParameters, ct))
        {
            return true;
        }

        // A published later proof can also approve earlier versions. Only the selected
        // entries' policies are being satisfied here; later policies are checked separately.
        var lastControllerValidatedIndex = validatedParameters.Count - 1;
        return lastControllerValidatedIndex > selectedIndex
            && await _witnessValidator.ValidateAllWitnessesAsync(
                session, entries, selectedIndex, validatedParameters, ct,
                proofsThroughIndex: lastControllerValidatedIndex);
    }

    private async Task<WitnessValidator.VerificationSession?> FetchWitnessSessionAsync(
        string did, CancellationToken ct, bool optional = false)
    {
        var witnessUrl = DidUrlMapper.MapToWitnessUrl(did);
        byte[]? content;
        try
        {
            content = await _httpClient.FetchWitnessFileAsync(witnessUrl, ct);
        }
        catch (Exception ex) when (optional)
        {
            ct.ThrowIfCancellationRequested();
            var reason = ex is OperationCanceledException ? "request timed out" : "transport error";
            _logger.LogWarning("Optional witness file retrieval for {Did} failed: {Reason}.",
                FormatDidForLog(did), reason);
            return null;
        }

        ct.ThrowIfCancellationRequested();
        if (content is null)
        {
            if (optional)
                _logger.LogDebug("Optional witness file unavailable for later metadata for {Did}.",
                    FormatDidForLog(did));

            return null;
        }

        var file = WitnessValidator.ParseWitnessFile(content, out var parseError, ct);
        if (file is null)
        {
            _logger.LogWarning("did-witness.json for {Did} could not be parsed: {Reason}",
                FormatDidForLog(did), parseError);
            return null;
        }

        return _witnessValidator.CreateSession(file, ct);
    }

    private async Task<int> FindLastValidMetadataIndexAsync(
        string did, IReadOnlyList<LogEntry> entries, int selectedIndex,
        IReadOnlyList<LogEntryParameters> validatedParameters,
        WitnessValidator.VerificationSession? witnessSession, CancellationToken ct)
    {
        var lastControllerValidatedIndex = validatedParameters.Count - 1;
        if (WitnessValidator.FindFirstWitnessRequiredIndex(
                validatedParameters, lastControllerValidatedIndex, ct, selectedIndex + 1)
            is not int firstRequiredIndex)
        {
            return lastControllerValidatedIndex;
        }

        witnessSession ??= await FetchWitnessSessionAsync(did, ct, optional: true);
        var lastVerifiedIndex = firstRequiredIndex - 1;
        if (witnessSession is not { } session)
            return lastVerifiedIndex;

        Task<bool> IsWitnessedThroughAsync(int index) =>
            _witnessValidator.ValidateAllWitnessesAsync(
                session, entries, index, validatedParameters, ct,
                fromIndex: firstRequiredIndex, proofsThroughIndex: lastControllerValidatedIndex);

        // A fixed proof horizon makes the obligations monotonic. Try the whole tail first,
        // then shrink the unresolved range. Keep a verified lower bound if the budget runs out.
        if (await IsWitnessedThroughAsync(lastControllerValidatedIndex))
            return lastControllerValidatedIndex;

        var firstUnverifiedIndex = lastControllerValidatedIndex;
        while (firstUnverifiedIndex - lastVerifiedIndex > 1)
        {
            var middleIndex = lastVerifiedIndex + (firstUnverifiedIndex - lastVerifiedIndex) / 2;
            if (await IsWitnessedThroughAsync(middleIndex))
                lastVerifiedIndex = middleIndex;
            else
                firstUnverifiedIndex = middleIndex;
        }

        return lastVerifiedIndex;
    }

    protected override async Task<DidUpdateResult> UpdateCoreAsync(
        string did, DidUpdateOptions options, CancellationToken ct)
    {
        if (options is not DidWebVhUpdateOptions updateOptions)
            throw new ArgumentException($"Options must be {nameof(DidWebVhUpdateOptions)}.", nameof(options));

        if (updateOptions.SigningKey.KeyType != KeyType.Ed25519)
            throw new ArgumentException("did:webvh requires an Ed25519 signing key.");

        // Snapshot the caller's witness proofs once at the trust boundary, before any await
        // (issue #135 review round 2, finding 3), and consume CurrentWitnessContent whenever it
        // is supplied — not only when a new proof batch accompanies it (finding 2): supplied
        // content that cannot be parsed must fail the operation, never be silently ignored.
        var witnessProofs = SnapshotWitnessProofs(
            updateOptions.WitnessProofs, nameof(updateOptions.WitnessProofs), ct);
        var existingWitness = ParseRequiredWitnessContent(
            updateOptions.CurrentWitnessContent,
            nameof(updateOptions.CurrentWitnessContent),
            ct);

        // Parse and validate existing log
        var entries = LogEntrySerializer.ParseJsonLines(updateOptions.CurrentLogContent);
        var effectiveParams = await _chainValidator.ValidateChainAsync(
            entries, Clock.GetUtcNow(), ct);

        // Bind the supplied log and new document to the target DID. Without these checks the
        // driver could emit a log the resolver rejects on identity grounds (resolution enforces
        // State.Id == did and the genesis-SCID binding — see ResolveCoreAsync above), or authorize
        // an update of A entirely with B's log/key. See issue #82. (Other resolution checks, e.g.
        // witness thresholds, are orthogonal — a witness-policy update still needs matching proofs
        // published for the resulting log to resolve.)
        RequireAppendableLogForDid(entries, effectiveParams, did);

        // Snapshot the caller's document exactly once at the trust boundary. The document is
        // read by validation, entry hashing, signing (across an await), the published log, and
        // the compatibility artifact; a mutable or dynamic collection inside a live caller
        // instance could otherwise present different contents to each stage, publishing bytes
        // that diverge from the hashed and signed bytes. Every check below — including the Id
        // binding — runs against this private copy.
        var snapshotDocument = updateOptions.NewDocument is { } callerDocument
            ? SnapshotDocument(callerDocument)
            : null;
        if (snapshotDocument is not null && snapshotDocument.Id.Value != did)
            throw new ArgumentException(
                $"NewDocument.Id must equal the DID being updated ('{did}').", nameof(options));

        // Build updated parameters (only include changed fields), snapshotting the caller's
        // collections exactly once — every later read (pre-rotation validation, change
        // comparison, hashing, signing, artifact serialization, reported evidence) uses this
        // private copy, so a mutable or dynamic IReadOnlyList cannot present different contents
        // to different stages of the operation.
        var newParams = BuildUpdateParameters(updateOptions.ParameterUpdates);

        LogChainValidator.ValidateTtl(newParams.Ttl, entries.Count + 1);
        if (newParams.UpdateKeys is { } declaredUpdateKeys)
            LogChainValidator.ValidateUpdateKeys(declaredUpdateKeys, entries.Count + 1);
        if (newParams.Watchers is { } declaredWatchers)
            LogChainValidator.ValidateWatchers(declaredWatchers, entries.Count + 1);

        // Select the keys that authorize this entry from the previous pre-rotation state.
        // A prior non-empty nextKeyHashes activates pre-rotation for this entry, which must
        // explicitly reveal committed updateKeys, explicitly carry its next commitments
        // (including [] to turn pre-rotation off), and sign with one of its own revealed keys.
        // Otherwise the previous effective updateKeys authorize the entry.
        IReadOnlyList<string> authorizedKeys;
        if (effectiveParams.NextKeyHashes is { Count: > 0 } previousNextKeyHashes)
        {
            if (newParams.UpdateKeys is not { Count: > 0 })
                throw new ArgumentException(
                    "Pre-rotation is active — updateKeys must be explicitly provided.");

            if (newParams.NextKeyHashes is null)
                throw new ArgumentException(
                    "Pre-rotation is active — nextKeyHashes must be explicitly provided.");

            foreach (var currentKey in newParams.UpdateKeys)
            {
                PreRotationManager.ValidateKeyRotation(
                    currentKey, previousNextKeyHashes, entries.Count + 1);
            }

            authorizedKeys = newParams.UpdateKeys;
        }
        else
        {
            authorizedKeys = effectiveParams.UpdateKeys is { Count: > 0 } previousUpdateKeys
                ? previousUpdateKeys
                : throw new ArgumentException("No update key is authorized to append an entry.");
        }

        var signerMultibase = updateOptions.SigningKey.MultibasePublicKey;
        if (!authorizedKeys.Contains(signerMultibase, StringComparer.Ordinal))
            throw new ArgumentException("SigningKey is not an authorized update key.");

        var previousEntry = entries[^1];

        // Build updated document: the caller's snapshot, or the previous parsed document
        // (whose wire provenance carries signed nested members into the new head verbatim).
        var newDocument = snapshotDocument ?? previousEntry.State;

        RequireValidWitnessPolicy(newParams.Witness, nameof(options));

        // Determine whether this update touched the method's authorization material, by
        // comparing the effective parameters before and after the merge. Surfaced on the
        // result so a method-agnostic caller can enforce a document-only postcondition — the
        // authority (updateKeys etc.) never appears in the DID Document. This driver always
        // evaluates it, so it reports Changed or Unchanged (never Unknown). See issue #82.
        var newEffectiveParams = newParams.MergeWith(effectiveParams);
        var updateKeysUnchanged = StringSetEquals(effectiveParams.UpdateKeys, newEffectiveParams.UpdateKeys);
        var authorizationChange = !updateKeysUnchanged || HasPolicyChange(effectiveParams, newEffectiveParams)
            ? AuthorizationChangeStatus.Changed
            : AuthorizationChangeStatus.Unchanged;

        // Key-specific evidence for rotation consumers (issues #91 and #98): whether the effective
        // updateKeys set itself changed — a witness- or pre-rotation-policy-only change must not
        // read as a rotation — plus distinct complete sets for the entry just authorized and the
        // next entry. Folding the set comparison into the coarse status above makes
        // UpdateKeyChange == Changed structurally imply AuthorizationChange == Changed.
        //
        // The before/after effective updateKeys comparison is concrete even while pre-rotation
        // remains active. What fresh nextKeyHashes conceal is only the keys eligible to authorize
        // the next entry, so EffectiveUpdateKeys remains fail-closed (null) in that state. The
        // already validated authorizedKeys set is the complete set eligible to authorize this
        // appended entry: prior effective keys in ordinary mode, or the current explicit keys
        // matched against prior commitments while pre-rotation governs the entry.
        var preRotationActiveAfterUpdate = newEffectiveParams.NextKeyHashes is { Count: > 0 };
        var updateKeyChange = updateKeysUnchanged
            ? AuthorizationChangeStatus.Unchanged
            : AuthorizationChangeStatus.Changed;

        // Read-only copies: reported evidence must not be mutable after return, whether via the
        // caller's original list or a consumer downcast.
        IReadOnlyList<string> revealedUpdateKeys = Array.AsReadOnly(authorizedKeys.ToArray());
        IReadOnlyList<string>? effectiveUpdateKeys = null;
        if (!preRotationActiveAfterUpdate && newEffectiveParams.UpdateKeys is { } nextAuthorizedKeys)
            effectiveUpdateKeys = Array.AsReadOnly(nextAuthorizedKeys.ToArray());

        // Build new entry — hash includes previous versionId per spec
        var versionNumber = entries.Count + 1;
        var versionNumberText = versionNumber.ToString(CultureInfo.InvariantCulture);
        var nextVersionTime = await GetNextVersionTimeAsync(previousEntry.VersionTime, ct);
        var newEntry = new LogEntry
        {
            VersionId = previousEntry.VersionId,
            VersionTime = nextVersionTime,
            Parameters = newParams,
            State = newDocument
        };

        // Compute entry hash from the entry with previous versionId
        var entryJsonWithoutProof = LogEntrySerializer.SerializeWithoutProof(newEntry);
        var entryHash = ScidGenerator.ComputeEntryHash(entryJsonWithoutProof);
        newEntry = newEntry with { VersionId = $"{versionNumberText}-{entryHash}" };

        // Re-serialize with correct versionId
        entryJsonWithoutProof = LogEntrySerializer.SerializeWithoutProof(newEntry);

        // The parallel did:web document is built before signing, so an invalid projection fails
        // before any signature is produced (issue #145).
        var didJsonContent = Encoding.UTF8.GetString(DidWebCompatibility.GenerateDidJson(did, newDocument));

        // Sign with Data Integrity Proof
        var proofValue = await CreateProofValueAsync(
            entryJsonWithoutProof, updateOptions.SigningKey, signerMultibase, newEntry.VersionTime, ct);

        newEntry = newEntry with { Proof = [proofValue] };

        // Build updated log (as UTF-8 strings for consumer convenience)
        var allEntries = new List<LogEntry>(entries) { newEntry };
        var logContent = Encoding.UTF8.GetString(LogEntrySerializer.ToJsonLines(allEntries));

        var updateArtifacts = new Dictionary<string, object>
        {
            [DidWebVhArtifacts.DidJsonl] = logContent,
            [DidWebVhArtifacts.DidJson] = didJsonContent
        };

        if (existingWitness is not null || witnessProofs is { Count: > 0 })
        {
            var merged = WitnessValidator.MergeWitnessProofs(existingWitness, witnessProofs ?? []);
            updateArtifacts[DidWebVhArtifacts.DidWitnessJson] = Encoding.UTF8.GetString(WitnessValidator.SerializeWitnessFile(merged));
        }

        return new DidUpdateResult
        {
            DidDocument = newDocument,
            Artifacts = updateArtifacts,
            AuthorizationChange = authorizationChange,
            UpdateKeyChange = updateKeyChange,
            RevealedUpdateKeys = revealedUpdateKeys,
            EffectiveUpdateKeys = effectiveUpdateKeys
        };
    }

    /// <summary>
    /// Snapshots caller-supplied witness proofs exactly once — the outer list AND every
    /// nested <c>Proofs</c> list — at the public operation boundary, before any await. A
    /// hostile <see cref="IReadOnlyList{T}"/> implementation can present different contents
    /// per enumeration; everything downstream (merge, serialization, the published artifact)
    /// reads only this private copy. <see cref="DataIntegrityProofValue"/> is immutable, so
    /// sharing the proof instances themselves is safe.
    /// </summary>
    private static IReadOnlyList<WitnessProofEntry>? SnapshotWitnessProofs(
        IReadOnlyList<WitnessProofEntry>? witnessProofs,
        string paramName,
        CancellationToken ct)
    {
        if (witnessProofs is null)
            return null;

        var snapshot = new List<WitnessProofEntry>();
        foreach (var entry in witnessProofs)
        {
            // A null entry or proof list is reported by the guard below, as ArgumentException.
            snapshot.Add(entry?.Proofs is null
                ? entry!
                : new WitnessProofEntry { VersionId = entry.VersionId, Proofs = entry.Proofs.ToList() });
        }

        WitnessValidator.RequirePublishableProofs(snapshot, paramName, ct);
        return snapshot;
    }

    /// <summary>
    /// Parses caller-supplied <c>CurrentWitnessContent</c>, throwing when supplied content
    /// cannot be parsed: silently publishing a witness artifact stripped of the caller's
    /// existing proofs — or silently ignoring the supplied file altogether — would be a
    /// dishonest Success (issue #135 review round 2, finding 2). Returns null only when no
    /// content was supplied.
    /// </summary>
    private static WitnessFile? ParseRequiredWitnessContent(
        byte[]? content,
        string paramName,
        CancellationToken ct)
    {
        if (content is null)
            return null;

        var parsed = WitnessValidator.ParseWitnessFile(content, out var witnessParseError, ct)
            ?? throw new ArgumentException(
                "CurrentWitnessContent is not a parseable did:webvh v1.0 did-witness.json " +
                $"({witnessParseError}). Fix the file (a pre-3.2 NetDid file needs the " +
                "issue #135 migration) or omit CurrentWitnessContent to publish only the " +
                "supplied WitnessProofs.",
                paramName);
        WitnessValidator.RequirePublishableProofs(parsed.Entries, paramName, ct);
        return parsed;
    }

    protected override async Task<DidDeactivateResult> DeactivateCoreAsync(
        string did, DidDeactivateOptions options, CancellationToken ct)
    {
        if (options is not DidWebVhDeactivateOptions deactivateOptions)
            throw new ArgumentException($"Options must be {nameof(DidWebVhDeactivateOptions)}.", nameof(options));

        if (deactivateOptions.SigningKey.KeyType != KeyType.Ed25519)
            throw new ArgumentException("did:webvh requires an Ed25519 signing key.");

        // Same witness trust-boundary handling as Update (issue #135 review round 2, findings
        // 2-3). Deactivation is never blocked by a bad witness file: the caller can retry
        // without CurrentWitnessContent to publish the supplied proofs alone.
        var witnessProofs = SnapshotWitnessProofs(
            deactivateOptions.WitnessProofs, nameof(deactivateOptions.WitnessProofs), ct);
        var existingWitness = ParseRequiredWitnessContent(
            deactivateOptions.CurrentWitnessContent,
            nameof(deactivateOptions.CurrentWitnessContent),
            ct);

        // Parse and validate existing log
        var entries = LogEntrySerializer.ParseJsonLines(deactivateOptions.CurrentLogContent);
        var effectiveParams = await _chainValidator.ValidateChainAsync(
            entries, Clock.GetUtcNow(), ct);

        // Bind the supplied log to the target DID (see issue #82 and UpdateCoreAsync).
        RequireAppendableLogForDid(entries, effectiveParams, did);

        var signerMultibase = deactivateOptions.SigningKey.MultibasePublicKey;

        var previousEntry = entries[^1];

        LogEntryParameters deactivationParams;
        if (effectiveParams.NextKeyHashes is { Count: > 0 } previousNextKeyHashes)
        {
            // The entry that turns pre-rotation off is still governed by pre-rotation. Reveal
            // the supplied committed key explicitly, end pre-rotation with [], and authorize
            // this deactivation entry with that current key.
            PreRotationManager.ValidateKeyRotation(
                signerMultibase, previousNextKeyHashes, entries.Count + 1);
            // A committed key is only hash-checked; it becomes this entry's updateKeys, which the
            // resolver requires to be an Ed25519 Multikey, so check that before signing.
            RequireEd25519UpdateKey(signerMultibase);
            deactivationParams = new LogEntryParameters
            {
                UpdateKeys = [signerMultibase],
                NextKeyHashes = [],
                Deactivated = true
            };
        }
        else
        {
            if (effectiveParams.UpdateKeys?.Contains(signerMultibase, StringComparer.Ordinal) != true)
                throw new ArgumentException("SigningKey is not an authorized update key.");

            deactivationParams = new LogEntryParameters
            {
                Deactivated = true
            };
        }

        // Build deactivation entry with minimal document
        var versionNumber = entries.Count + 1;
        var versionNumberText = versionNumber.ToString(CultureInfo.InvariantCulture);
        var minimalDoc = new DidDocument { Id = new Did(did) };

        var deactivationVersionTime = await GetNextVersionTimeAsync(previousEntry.VersionTime, ct);
        var deactivationEntry = new LogEntry
        {
            VersionId = previousEntry.VersionId,
            VersionTime = deactivationVersionTime,
            Parameters = deactivationParams,
            State = minimalDoc
        };

        // Compute entry hash
        var entryJsonWithoutProof = LogEntrySerializer.SerializeWithoutProof(deactivationEntry);
        var entryHash = ScidGenerator.ComputeEntryHash(entryJsonWithoutProof);
        deactivationEntry = deactivationEntry with { VersionId = $"{versionNumberText}-{entryHash}" };

        // Re-serialize with correct versionId
        entryJsonWithoutProof = LogEntrySerializer.SerializeWithoutProof(deactivationEntry);

        // Sign with Data Integrity Proof
        var proofValue = await CreateProofValueAsync(
            entryJsonWithoutProof, deactivateOptions.SigningKey, signerMultibase, deactivationEntry.VersionTime, ct);

        deactivationEntry = deactivationEntry with { Proof = [proofValue] };

        // Build updated log (as UTF-8 strings for consumer convenience)
        var allEntries = new List<LogEntry>(entries) { deactivationEntry };
        var logContent = Encoding.UTF8.GetString(LogEntrySerializer.ToJsonLines(allEntries));

        var deactivateArtifacts = new Dictionary<string, object>
        {
            [DidWebVhArtifacts.DidJsonl] = logContent
        };

        if (existingWitness is not null || witnessProofs is { Count: > 0 })
        {
            var merged = WitnessValidator.MergeWitnessProofs(existingWitness, witnessProofs ?? []);
            deactivateArtifacts[DidWebVhArtifacts.DidWitnessJson] = Encoding.UTF8.GetString(WitnessValidator.SerializeWitnessFile(merged));
        }

        return new DidDeactivateResult
        {
            Success = true,
            Artifacts = deactivateArtifacts
        };
    }

    // --- Private helpers ---

    // Maximum aggregate monotonic time an Update/Deactivate call will spend waiting for the
    // wall clock to reach the next authorable whole second. Covers same-second writes (which
    // normally need < 1 s) with scheduling margin. One deadline spans every retry so a stalled
    // or backward-moving UTC clock cannot restart the budget indefinitely.
    private static readonly TimeSpan MaxVersionTimeWait = TimeSpan.FromSeconds(2);

    // NetDid authors whole-second versionTimes so the DID Core §7.3 whole-second
    // created/updated projection of the same instant still identifies the entry (issue #127).
    // The did:webvh Update algorithm requires the entry timestamp to be "the time the DID
    // will be retrieved by a witness or resolver, or before" — resolver-side skew tolerance
    // is leniency for READING, not permission to WRITE future time — so a same-second write
    // WAITS for the next whole second to actually arrive rather than manufacturing it
    // (sustained rate: ~1 write/second). When the next strictly increasing whole-second
    // timestamp cannot be reached within the aggregate wait budget (because of a future-dated
    // head, stalled/backward UTC clock, or severe clock skew), authoring fails closed with a
    // retry-after-the-clock-advances contract.
    // That applies to Deactivate too: under strict monotonicity and no-future-authoring,
    // immediately revoking past an arbitrarily future head is impossible, and an honest
    // failure beats returning Success for an entry conforming resolvers reject (see #131
    // for the read-side enforcement of the same rule).
    private async Task<DateTimeOffset> GetNextVersionTimeAsync(
        DateTimeOffset previous, CancellationToken ct)
    {
        var previousSecond = WebVhTimestamp.TruncateToWholeSecond(previous);
        if (DateTimeOffset.MaxValue - previousSecond < TimeSpan.FromSeconds(1))
            throw new ArgumentException(
                "The supplied DID log's latest versionTime cannot be advanced.");

        var target = previousSecond.AddSeconds(1);
        var waitStarted = Clock.GetTimestamp();

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            var elapsed = Clock.GetElapsedTime(waitStarted);
            var deadlineExceeded =
                elapsed < TimeSpan.Zero || elapsed > MaxVersionTimeWait;
            var now = Clock.GetUtcNow();
            var nowSecond = WebVhTimestamp.TruncateToWholeSecond(now);
            if (!deadlineExceeded && nowSecond > previous)
                return nowSecond;

            var wait = target - now;
            if (deadlineExceeded
                || elapsed >= MaxVersionTimeWait
                || wait > MaxVersionTimeWait - elapsed)
                throw new ArgumentException(
                    "The next strictly increasing whole-second versionTime cannot be " +
                    "reached within NetDid's aggregate authoring wait of 2 seconds. " +
                    "The entry cannot be appended without using a future timestamp; " +
                    "retry after the local clock advances.");

            await Task.Delay(wait, Clock, ct);
        }
    }

    private static void RequireValidWitnessPolicy(WitnessConfig? config, string parameterName)
    {
        var error = WitnessPolicyValidator.GetValidationError(config);
        if (error is not null)
            throw new ArgumentException(error, parameterName);
    }

    private static string BuildDidTemplate(string domain, string? path, string placeholder)
    {
        if (path is not null)
            return $"did:webvh:{placeholder}:{domain}:{path.Replace("/", ":")}";
        return $"did:webvh:{placeholder}:{domain}";
    }

    /// <summary>
    /// A key a write is about to name in <c>updateKeys</c> must be an Ed25519 Multikey before anything
    /// is signed. The resolver applies the same rule to every entry
    /// (<see cref="LogChainValidator.ValidateUpdateKeys"/>), so a write must not sign an entry it rejects.
    /// </summary>
    private static void RequireEd25519UpdateKey(string? multibase)
    {
        try
        {
            LogChainValidator.ValidateUpdateKeys([multibase!], version: 1);
        }
        catch (LogChainValidationException)
        {
            throw new ArgumentException(
                "did:webvh requires an Ed25519 update key: the signer's MultibasePublicKey is not a valid Ed25519 Multikey.");
        }
    }

    private static DidDocument BuildDocumentTemplate(
        string didTemplate, DidWebVhCreateOptions options, string updateKeyMultibase)
    {
        var didValue = new Did(didTemplate);
        var vmId = $"{didTemplate}#{updateKeyMultibase}";

        var verificationMethods = new List<VerificationMethod>
        {
            new()
            {
                Id = vmId,
                Type = "Multikey",
                Controller = didValue,
                PublicKeyMultibase = updateKeyMultibase
            }
        };

        if (options.AdditionalVerificationMethods is not null)
            verificationMethods.AddRange(options.AdditionalVerificationMethods);

        var authentication = new List<VerificationRelationshipEntry>
        {
            VerificationRelationshipEntry.FromReference(vmId)
        };
        var assertionMethod = new List<VerificationRelationshipEntry>
        {
            VerificationRelationshipEntry.FromReference(vmId)
        };
        var capabilityInvocation = new List<VerificationRelationshipEntry>
        {
            VerificationRelationshipEntry.FromReference(vmId)
        };
        var capabilityDelegation = new List<VerificationRelationshipEntry>
        {
            VerificationRelationshipEntry.FromReference(vmId)
        };

        // Build alsoKnownAs with did:web equivalent
        var didWebEquivalent = $"did:web:{options.Domain}";
        if (options.Path is not null)
            didWebEquivalent += $":{options.Path.Replace("/", ":")}";

        return new DidDocument
        {
            Id = didValue,
            AlsoKnownAs = [didWebEquivalent],
            VerificationMethod = verificationMethods,
            Authentication = authentication,
            AssertionMethod = assertionMethod,
            CapabilityInvocation = capabilityInvocation,
            CapabilityDelegation = capabilityDelegation,
            Service = options.Services?.ToList()
        };
    }

    private static LogEntryParameters BuildGenesisParameters(DidWebVhCreateOptions options,
        string updateKeyMultibase, string scidPlaceholder)
    {
        WitnessConfig? witness = null;
        if (options.WitnessDids is { Count: > 0 } || options.WitnessThreshold != 0)
        {
            witness = new WitnessConfig
            {
                Threshold = options.WitnessThreshold,
                Witnesses = options.WitnessDids?.Select(id => new WitnessEntry
                {
                    Id = id,
                    Weight = 1
                }).ToList()
            };
        }

        return new LogEntryParameters
        {
            Method = MethodVersion,
            Scid = scidPlaceholder,
            UpdateKeys = [updateKeyMultibase],
            NextKeyHashes = options.PreRotationCommitments,
            Watchers = options.Watchers?.ToArray(),
            Deactivated = false,
            Witness = witness
        };
    }

    private static DidWebVhWitnessMetadata ProjectWitnessMetadata(WitnessConfig? policy)
    {
        if (policy is null || policy.IsDisabled)
            return new DidWebVhWitnessMetadata();

        return new DidWebVhWitnessMetadata
        {
            Threshold = policy.Threshold.ToString(CultureInfo.InvariantCulture),
            Witnesses = policy.Witnesses!.Select(witness => new DidWebVhWitnessMetadata.Entry(witness.Id))
                .ToList().AsReadOnly()
        };
    }

    /// <summary>
    /// Translates the caller's requested updates into a new entry's parameter delta, defensively
    /// copying every collection. <see cref="IReadOnlyList{T}"/> is a read contract, not an
    /// immutability guarantee: without the copies, a mutable or dynamic implementation could show
    /// one key set to validation and the change comparison, another to hashing/signing and the
    /// serialized artifact, and a third to the reported evidence — yielding a chain-valid log
    /// whose <see cref="DidUpdateResult"/> evidence describes a rotation that never happened.
    /// </summary>
    private static LogEntryParameters BuildUpdateParameters(DidWebVhParameterUpdates? updates)
    {
        if (updates is null)
            return new LogEntryParameters();

        return new LogEntryParameters
        {
            UpdateKeys = updates.UpdateKeys?.ToArray(),
            NextKeyHashes = updates.NextKeyHashes?.ToArray(),
            Watchers = updates.Watchers?.ToArray(),
            Witness = SnapshotWitnessConfig(updates.Witness),
            Ttl = updates.Ttl
        };
    }

    /// <summary>
    /// Deep-copies a caller-supplied DID Document through one JSON-LD serialization round-trip,
    /// so hashing, signing, publication, and the reported result all observe a single read of
    /// the caller's (possibly mutable or dynamic) collections. The round-trip is the same
    /// projection publication applies — the log entry's <c>state</c> is always emitted as
    /// JSON-LD — so it changes no published bytes; a document without an explicit
    /// <c>@context</c> materializes the same default context publication would add.
    /// </summary>
    private static DidDocument SnapshotDocument(DidDocument document)
        => DidDocumentSerializer.Deserialize(
            DidDocumentSerializer.Serialize(document, DidContentTypes.JsonLd));

    /// <summary>
    /// Copies a caller-supplied witness policy so its entry list cannot change between
    /// validation and serialization. <see cref="WitnessEntry"/> itself is sealed with init-only
    /// members, so copying the list suffices; the internal wire-presence flags are preserved so
    /// disabled-policy detection behaves identically to the original instance.
    /// </summary>
    private static WitnessConfig? SnapshotWitnessConfig(WitnessConfig? witness)
    {
        if (witness is null)
            return null;

        return new WitnessConfig
        {
            Threshold = witness.Threshold,
            Witnesses = witness.Witnesses?.ToArray(),
            ThresholdPropertyPresent = witness.ThresholdPropertyPresent,
            WitnessesPropertyPresent = witness.WitnessesPropertyPresent
        };
    }

    /// <summary>
    /// Precondition for appending to a supplied log: it must not already be deactivated, its latest
    /// entry's document must be the DID we were asked to operate on, and its genesis SCID must match
    /// the SCID in that DID. Mirrors the identity invariants resolution enforces (<c>State.Id == did</c>,
    /// the genesis-SCID binding, and "cannot append after deactivation"), so the driver cannot emit a
    /// log that its own resolver rejects <b>on DID/SCID identity grounds</b>. (Other resolution checks,
    /// such as witness thresholds, are orthogonal and can still fail — see <see cref="UpdateCoreAsync"/>.)
    /// See issue #82.
    /// </summary>
    private static void RequireAppendableLogForDid(
        IReadOnlyList<LogEntry> entries, LogEntryParameters effectiveParams, string did)
    {
        if (effectiveParams.Deactivated == true)
            throw new ArgumentException(
                "The supplied DID log is already deactivated and cannot be updated.");

        // entries is non-empty here: ValidateChainAsync has already run and throws on an empty log.
        if (entries[^1].State.Id.Value != did)
            throw new ArgumentException(
                $"The supplied CurrentLogContent does not belong to the DID being operated on ('{did}').");

        // Bind the DID's self-certifying SCID to the supplied log's genesis. State.Id above is
        // an attacker-settable document field, whereas the SCID pins the genesis authority. This
        // stops an update/deactivation of the target DID from being authorized by an unrelated
        // (attacker-owned) log whose latest entry merely claims the target's id. Mirrors the
        // resolution-side binding, so the writer cannot emit a log the resolver rejects on
        // DID/SCID identity grounds. #82.
        if (DidUrlMapper.ExtractScid(did) != entries[0].Parameters.Scid)
            throw new ArgumentException(
                $"The supplied CurrentLogContent's genesis SCID does not match the DID being operated on ('{did}').");
    }

    /// <summary>
    /// True when the effective policy material — <c>nextKeyHashes</c> or <c>witness</c> config —
    /// differs between two parameter sets. <c>ttl</c> is deliberately
    /// excluded (it is a caching hint, not authority). Together with the <c>updateKeys</c> set
    /// comparison computed at the call site, this drives
    /// <see cref="DidUpdateResult.AuthorizationChange"/> (a change to either kind of material).
    /// </summary>
    private static bool HasPolicyChange(LogEntryParameters before, LogEntryParameters after)
    {
        if (!StringSetEquals(before.NextKeyHashes, after.NextKeyHashes))
            return true;
        if (!WitnessConfigEquals(before.Witness, after.Witness))
            return true;
        return false;
    }

    /// <summary>Order-insensitive, ordinal set equality; a null list is treated as empty.</summary>
    private static bool StringSetEquals(IReadOnlyList<string>? a, IReadOnlyList<string>? b)
    {
        var setA = a is null ? new HashSet<string>(StringComparer.Ordinal) : new HashSet<string>(a, StringComparer.Ordinal);
        var setB = b is null ? new HashSet<string>(StringComparer.Ordinal) : new HashSet<string>(b, StringComparer.Ordinal);
        return setA.SetEquals(setB);
    }

    /// <summary>
    /// Value equality for witness configuration under did:webvh 1.0: same threshold and same set
    /// of witness ids. Ordering and legacy weight values are semantically inert. Null and the empty
    /// disabling configuration are equivalent.
    /// </summary>
    private static bool WitnessConfigEquals(WitnessConfig? a, WitnessConfig? b)
    {
        if (ReferenceEquals(a, b))
            return true;
        if ((a?.Threshold ?? 0) != (b?.Threshold ?? 0))
            return false;

        var idsA = (a?.Witnesses ?? [])
            .Select(entry => entry.Id.Normalize(NormalizationForm.FormC))
            .ToHashSet(StringComparer.Ordinal);
        var idsB = (b?.Witnesses ?? [])
            .Select(entry => entry.Id.Normalize(NormalizationForm.FormC))
            .ToHashSet(StringComparer.Ordinal);
        return idsA.SetEquals(idsB);
    }

    /// <summary>
    /// Returns the original JSON Lines content through the requested non-blank record.
    /// The line separator after that record is excluded so an unchecked later record cannot
    /// leak through the raw artifact. Parsing has already proven that the requested number of
    /// records exists; failure here therefore indicates an internal parser/prefix mismatch.
    /// </summary>
    private static string GetRawJsonLinesPrefix(byte[] content, int entryCount)
    {
        var text = LogEntrySerializer.DecodeUtf8(content);
        var lineStart = 0;
        var entriesSeen = 0;

        while (lineStart < text.Length)
        {
            var newlineIndex = text.IndexOf('\n', lineStart);
            var lineEnd = newlineIndex >= 0 ? newlineIndex : text.Length;
            var hasContent = false;
            for (var i = lineStart; i < lineEnd; i++)
            {
                if (!char.IsWhiteSpace(text[i]))
                {
                    hasContent = true;
                    break;
                }
            }

            if (hasContent && ++entriesSeen == entryCount)
            {
                var prefixEnd = lineEnd;
                if (prefixEnd > lineStart && text[prefixEnd - 1] == '\r')
                    prefixEnd--;

                return text[..prefixEnd];
            }

            if (newlineIndex < 0)
                break;

            lineStart = newlineIndex + 1;
        }

        throw new InvalidOperationException(
            "The parsed did:webvh log does not contain the requested JSON Lines prefix.");
    }

    /// <summary>
    /// Find the target entry index based on resolution options.
    /// Returns -1 if a specific version was requested but not found.
    /// </summary>
    internal static int FindTargetIndex(
        IReadOnlyList<LogEntry> entries, DidResolutionOptions? options)
    {
        if (options is null)
            return entries.Count - 1; // Latest entry

        // Chain validation requires contiguous ordinals starting at one. It authenticates the
        // prefix through this position before resolution returns the selected entry.
        if (options.VersionNumber is { } versionNumber)
            return versionNumber > 0 && versionNumber <= entries.Count ? versionNumber - 1 : -1;

        // VersionId filtering
        if (options.VersionId is not null)
        {
            for (int i = 0; i < entries.Count; i++)
            {
                if (entries[i].VersionId == options.VersionId)
                    return i;
            }
            return -1; // Requested version not found
        }

        // VersionTime filtering — find latest entry at or before the specified time. A caller
        // that supplies an invalid timestamp requested a constrained resolution; never weaken
        // that request by silently falling back to the latest entry.
        if (options.VersionTime is not null)
        {
            if (!WebVhTimestamp.TryParse(options.VersionTime, out var versionTime))
                return -1;

            int bestIndex = -1;
            for (int i = 0; i < entries.Count; i++)
            {
                if (entries[i].VersionTime <= versionTime)
                    bestIndex = i;
                else
                    break;
            }
            return bestIndex; // -1 if no entry found before the specified time
        }

        return entries.Count - 1; // Default to latest
    }
}
