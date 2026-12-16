using NetCid;
using AwesomeAssertions;
using NetCrypto;
using NetDid.Method.Ethr.Crypto;
using NetDid.Method.Ethr.Emulator;
using NetDid.Method.Ethr.Erc1056;
using NetDid.Method.Ethr.Rpc;
using NetDid.Method.Ethr.Transactions;
using NSubstitute;
using Xunit;

namespace NetDid.Method.Ethr.Tests;

/// <summary>
/// A single Update must never make a DID permanently unresolvable. The key-material path
/// was fixed once (RedTeamWritePathTests.B1); this sweeps the OTHER values that reach the
/// document builder from an attribute — service endpoints, non-UTF-8 bytes, and every
/// remaining <c>did/pub</c> algorithm — because a partial fix here is indistinguishable
/// from a working one until the exact untested input shows up on-chain. Values NetDid refuses
/// to publish are written straight to the registry, as any other ERC-1056 tool could (issue #145).
/// </summary>
public class BrickProbeTests
{
    private const string Registry = "0x03d5003bf0e79c5f5223588f347eba39afbc3818";

    private const ulong ChainId = 11155111;

    private static (KeyPairSigner Signer, string Address) NewActor()
    {
        var pair = new DefaultKeyGenerator().Generate(KeyType.Secp256k1);
        return (new KeyPairSigner(pair, new DefaultCryptoProvider()),
                EthereumAddress.FromCompressedPublicKey(pair.PublicKey).ToLowerInvariant());
    }

    private static (KeyPair Key, string Address) NewRawActor()
    {
        var pair = new DefaultKeyGenerator().Generate(KeyType.Secp256k1);
        return (pair, EthereumAddress.FromCompressedPublicKey(pair.PublicKey).ToLowerInvariant());
    }

    private static DidEthrMethod MethodFor(IEthereumRpcClient client)
        => new(new SingleNetworkRpcFactory("sepolia", client),
               [KnownNetworks.Sepolia with { RpcUrl = "http://emulated.local" }],
               new DefaultKeyGenerator());

    // A direct setAttribute from the identity's owner, bypassing NetDid's Update validation.
    private static async Task<DidEthrMethod> PublishRawAttributeAsync(
        EmulatedEthereumChain chain, KeyPair owner, string address, string name, byte[] value,
        ulong gasLimit = 100_000)
    {
        await SendCalldataAsync(chain, owner, address,
            Erc1056TransactionBuilder.SetAttribute(address, name, value, 86_400).DirectCalldata, gasLimit);
        return MethodFor(chain);
    }

    private static async Task SendCalldataAsync(
        EmulatedEthereumChain chain, KeyPair owner, string address, string calldata, ulong gasLimit = 100_000)
    {
        var tx = new EthereumTransaction
        {
            Nonce    = await chain.GetTransactionCountAsync(address),
            GasPrice = 1_000_000_000,
            GasLimit = gasLimit,
            To       = Registry,
            Data     = Convert.FromHexString(calldata[2..]),
            ChainId  = ChainId,
        };
        var (signature, recoveryId) = Secp256k1Recoverable.Sign(owner.PrivateKey, tx.SigningDigest());
        var hash = await chain.SendRawTransactionAsync(tx.EncodeSigned(signature, recoveryId));
        (await chain.GetTransactionReceiptAsync(hash))!.Succeeded.Should().BeTrue();
    }

    // Replaces the bytes32 label in the calldata with the same label whose byte at `index` is
    // 0xFF, which is never valid UTF-8 (another ERC-1056 tool can write any bytes32).
    private static string WithInvalidUtf8Label(string calldata, string label, int index)
    {
        var bytes = System.Text.Encoding.ASCII.GetBytes(label);
        var original = Convert.ToHexString(bytes).ToLowerInvariant();
        bytes[index] = 0xff;
        calldata.Should().Contain(original);
        return calldata.Replace(original, Convert.ToHexString(bytes).ToLowerInvariant());
    }

    [Theory]
    [InlineData("")]                    // empty endpoint
    [InlineData("   ")]                 // whitespace only
    [InlineData("not a uri at all")]    // unparseable
    [InlineData("http://[bad")]         // malformed authority
    public async Task ServiceEndpoint_Malformed_DoesNotBrickTheDid(string endpoint)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var did = $"did:ethr:sepolia:{address}";

        var method = await PublishRawAttributeAsync(
            chain, owner, address, "did/svc/Hub", System.Text.Encoding.UTF8.GetBytes(endpoint));

        var resolved = await method.ResolveAsync(did);
        resolved.ResolutionMetadata.Error.Should().BeNull(
            $"a malformed service endpoint ('{endpoint}') must not erase the DID");
        resolved.DidDocument.Should().NotBeNull();
    }

    [Fact]
    public async Task ServiceEndpoint_NonUtf8Bytes_DoesNotBrickTheDid()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var did = $"did:ethr:sepolia:{address}";

        var method = await PublishRawAttributeAsync(
            chain, owner, address, "did/svc/Hub", [0xff, 0xfe, 0xfd]);

        (await method.ResolveAsync(did)).ResolutionMetadata.Error.Should().BeNull();
    }

    [Theory]
    [InlineData("did/pub/Ed25519/veriKey/base64")]
    [InlineData("did/pub/X25519/enc/base64")]
    [InlineData("did/pub/Multikey/veriKey/base64")]
    [InlineData("did/pub/Secp256k1/veriKey/hex")]
    public async Task EveryPubAlgorithm_WithAnUndecodableValue_DoesNotBrickTheDid(string name)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var did = $"did:ethr:sepolia:{address}";

        // NetDid's Update refuses such a value (PR #167 review), so publish it as another
        // ERC-1056 tool could; the resolver must still not brick the DID.
        var method = await PublishRawAttributeAsync(chain, owner, address, name, [1]);

        var resolved = await method.ResolveAsync(did);
        resolved.ResolutionMetadata.Error.Should().BeNull($"'{name}' with a 1-byte value");
        resolved.DidDocument.Should().NotBeNull();
    }

    // Adversarial pass on the final pass (F3): ethr-did-resolver decodes bytes32 names and
    // delegate types as strict UTF-8 and filters out an event it cannot decode: the event is
    // not counted, changes nothing, and does not move versionId (its previousChange still links
    // the history). NetDid decoded such labels as ASCII ('?') and counted them.
    [Fact]
    public async Task Issue145_UndecodableLabels_AreFilteredOutOfTheHistory()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var (_, delegateAddress) = NewRawActor();
        var did = $"did:ethr:sepolia:{address}";
        var endpoint = System.Text.Encoding.UTF8.GetBytes("https://hub.example");
        var addDelegate = Erc1056TransactionBuilder.AddDelegate(address, "veriKey", delegateAddress, 86_400).DirectCalldata;
        var setService = Erc1056TransactionBuilder.SetAttribute(address, "did/svc/Hub", endpoint, 86_400).DirectCalldata;

        await SendCalldataAsync(chain, owner, address, WithInvalidUtf8Label(addDelegate, "veriKey", 2));
        await SendCalldataAsync(chain, owner, address, WithInvalidUtf8Label(setService, "did/svc/Hub", 9));
        await SendCalldataAsync(chain, owner, address, addDelegate);
        await SendCalldataAsync(chain, owner, address, setService);
        var method = MethodFor(chain);
        var before = await method.ResolveAsync(did);
        await SendCalldataAsync(chain, owner, address, WithInvalidUtf8Label(setService, "did/svc/Hub", 9));
        var after = await method.ResolveAsync(did);

        after.ResolutionMetadata.Error.Should().BeNull();
        after.DidDocument!.Service.Should().ContainSingle().Which.Id.Should().Be(did + "#service-1");
        after.DidDocument.VerificationMethod!.Select(vm => vm.Id).Should().Contain(did + "#delegate-1")
            .And.NotContain(did + "#delegate-2");
        after.DocumentMetadata!.VersionId.Should().Be(before.DocumentMetadata!.VersionId);
        after.DocumentMetadata.Updated.Should().Be(before.DocumentMetadata.Updated);
    }

    /// <summary>Secp256k1 attribute values of the right length that are not points on the curve.</summary>
    public static TheoryData<string, string> OffCurveSecp256k1Values()
    {
        var pair = new DefaultKeyGenerator().Generate(KeyType.Secp256k1);
        var offCurve = KeyType.Secp256k1.ToUncompressed(pair.PublicKey);
        offCurve[^1] ^= 0x01;
        var xAtLeastP = new byte[65];
        xAtLeastP[0] = 0x04;
        Array.Fill(xAtLeastP, (byte)0xFF, 1, 32);
        // A compressed point whose x has no y on the curve: about half of all x values.
        var noY = new byte[33];
        noY[0] = 0x02;
        for (byte x = 1; KeyType.Secp256k1.IsValidEcPoint(noY) || noY[^1] == 0; x++)
            noY[^1] = x;
        return new TheoryData<string, string>
        {
            { "uncompressed point off the curve", Convert.ToHexString(offCurve) },
            { "uncompressed point with x >= p", Convert.ToHexString(xAtLeastP) },
            { "compressed x with no point", Convert.ToHexString(noY) },
        };
    }

    /// <summary>
    /// One off-curve secp256k1 key attribute used to make the whole DID resolve as
    /// <c>internalError</c>: <c>JwkConverter.ToPublicJwk</c> refuses the point with
    /// <c>CryptographicException</c>, which the builder's per-attribute skip did not catch. Only
    /// the identity owner can write the attribute, but it outlives an ownership transfer for its
    /// validity period. The entry is now skipped like any other undecodable key, and a valid key
    /// published next to it still appears.
    /// </summary>
    [Theory]
    [MemberData(nameof(OffCurveSecp256k1Values))]
    public async Task Secp256k1Attribute_OffTheCurve_IsSkippedNotBricking(string label, string valueHex)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var did = $"did:ethr:sepolia:{address}";
        var validKey = new DefaultKeyGenerator().Generate(KeyType.Secp256k1).PublicKey;
        await PublishRawAttributeAsync(chain, owner, address,
            "did/pub/Secp256k1/veriKey/hex", Convert.FromHexString(valueHex));
        var method = await PublishRawAttributeAsync(chain, owner, address,
            "did/pub/Secp256k1/veriKey/hex", validKey);

        var resolved = await method.ResolveAsync(did);

        resolved.ResolutionMetadata.Error.Should().BeNull(label);
        resolved.DidDocument!.VerificationMethod!.Where(vm => vm.PublicKeyJwk is not null)
            .Should().ContainSingle(label)
            .Which.PublicKeyJwk!.X.Should().Be(JwkConverter.ToPublicJwk(KeyType.Secp256k1, validKey).X);
    }

    /// <summary>
    /// Ed25519, X25519 and Multikey attribute values used to be base58-encoded without a length check.
    /// The encoder is quadratic in its input, so a 64 KiB value took seconds per resolution and a larger
    /// one could exhaust the resolution deadline, making the DID <c>internalError</c>. A wrong-length
    /// key was published as a verification method no verifier can use. Such values are now checked
    /// before encoding and dropped, and a valid key next to them still appears.
    /// </summary>
    [Theory]
    [InlineData("did/pub/Ed25519/veriKey/hex", 64 * 1024)]
    [InlineData("did/pub/Multikey/veriKey/hex", 64 * 1024)]
    [InlineData("did/pub/Ed25519/veriKey/hex", 31)]
    [InlineData("did/pub/X25519/enc/hex", 33)]
    public async Task OkpOrMultikeyAttribute_NotAValidKey_IsDroppedWithoutEncoding(string name, int length)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var did = $"did:ethr:sepolia:{address}";
        var value = new byte[length];
        new Random(7).NextBytes(value);
        using var valid = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        await PublishRawAttributeAsync(chain, owner, address, name, value, gasLimit: 30_000_000);
        var method = await PublishRawAttributeAsync(chain, owner, address, "did/pub/Ed25519/veriKey/hex", valid.PublicKey);
        // Generous for the bounded path (milliseconds); the unbounded 64 KiB encode took about 8 s.
        method.ResolutionDeadline = TimeSpan.FromSeconds(3);

        var resolved = await method.ResolveAsync(did);

        resolved.ResolutionMetadata.Error.Should().BeNull($"{name} with {length} bytes");
        resolved.DidDocument!.VerificationMethod!.Where(vm => vm.PublicKeyMultibase is not null)
            .Should().ContainSingle()
            .Which.PublicKeyMultibase.Should().Be(valid.MultibasePublicKey);
    }

    [Fact]
    public async Task MultikeyAttribute_UnknownCodec_IsDropped_KnownCodecIsKept()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var did = $"did:ethr:sepolia:{address}";
        using var valid = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        await PublishRawAttributeAsync(chain, owner, address, "did/pub/Multikey/veriKey/hex",
            Multicodec.Prefix(0x1234, new byte[32]));
        var method = await PublishRawAttributeAsync(chain, owner, address, "did/pub/Multikey/veriKey/hex",
            Multicodec.Prefix(KeyType.Ed25519.GetMulticodec(), valid.PublicKey));

        var resolved = await method.ResolveAsync(did);

        resolved.ResolutionMetadata.Error.Should().BeNull();
        resolved.DidDocument!.VerificationMethod!.Where(vm => vm.Type == "Multikey")
            .Should().ContainSingle()
            .Which.PublicKeyMultibase.Should().Be(valid.MultibasePublicKey);
    }

    /// <summary>
    /// ethr-did-resolver counts every <c>did/pub/</c> event but builds a verification method only when
    /// the name matches <c>^did\/(pub|svc)\/(\w+)(\/(\w+))?(\/(\w+))?$</c> (ASCII <c>\w</c>). NetDid
    /// split the name on <c>/</c> and built a key for any of them, so a controller could show a signing
    /// key to NetDid verifiers that ethr-did-resolver verifiers do not see (round-7 review). The
    /// counter is still consumed, so later keys keep the reference's <c>#delegate-N</c> ids.
    /// </summary>
    [Theory]
    [InlineData("did/pub/Ed25519/sigAuth/x/y")]
    [InlineData("did/pub/Ed25519/sigAuth/he-x")]
    [InlineData("did/pub/Ed25519/sigAuth/")]
    [InlineData("did/pub/Ed25519//hex")]
    [InlineData("did/pub/Ed-25519/veriKey/hex")]
    public async Task PubAttribute_NameOutsideTheReferenceGrammar_IsCountedButNotAKey(string name)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var did = $"did:ethr:sepolia:{address}";
        using var hidden = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        using var valid = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        await PublishRawAttributeAsync(chain, owner, address, name, hidden.PublicKey);
        var method = await PublishRawAttributeAsync(chain, owner, address, "did/pub/Ed25519/sigAuth/hex", valid.PublicKey);

        var resolved = await method.ResolveAsync(did);

        resolved.ResolutionMetadata.Error.Should().BeNull(name);
        var keys = resolved.DidDocument!.VerificationMethod!.Where(vm => vm.PublicKeyMultibase is not null).ToList();
        keys.Should().ContainSingle(name).Which.PublicKeyMultibase.Should().Be(valid.MultibasePublicKey);
        keys[0].Id.Should().Be($"{did}#delegate-2", "the refused name still consumed counter 1");
        resolved.DidDocument.VerificationMethod!.Select(vm => vm.Id).Should().NotContain($"{did}#delegate-1",
            "no verification method of any kind, publicKeyHex included, for a name outside the grammar");
        resolved.DidDocument.Authentication!.Select(a => a.Reference).Should().Equal(
            [$"{did}#controller", $"{did}#delegate-2"]);
    }

    [Theory]
    [InlineData("did/pub/Ed25519")]
    [InlineData("did/pub/Ed25519/veriKey")]
    [InlineData("did/pub/Ed25519/veriKey/hex")]
    public async Task PubAttribute_NameInsideTheReferenceGrammar_IsAKey(string name)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        using var key = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var method = await PublishRawAttributeAsync(chain, owner, address, name, key.PublicKey);

        var resolved = await method.ResolveAsync($"did:ethr:sepolia:{address}");

        resolved.DidDocument!.VerificationMethod!.Should().ContainSingle(vm => vm.PublicKeyMultibase == key.MultibasePublicKey, name);
    }

    /// <summary>
    /// PR #167 review: <c>UpdateAsync(AddAttributes)</c> sent and mined a <c>did/pub/</c> attribute
    /// that the document builder then omitted (a name outside ethr-did-resolver's grammar, or a value
    /// that is not a usable key), so the caller paid gas for a key that never appeared. The write path
    /// now asks the builder's own function and refuses such an attribute before any RPC.
    /// </summary>
    public static TheoryData<string, string> UnpublishableKeyAttributes()
    {
        using var ed = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var offCurve = KeyType.Secp256k1.ToUncompressed(new DefaultKeyGenerator().Generate(KeyType.Secp256k1).PublicKey);
        offCurve[^1] ^= 0x01;
        return new TheoryData<string, string>
        {
            { "did/pub/Ed25519/sigAuth/he-x", Convert.ToHexString(ed.PublicKey) },
            { "did/pub/Ed25519/sigAuth/x/y", Convert.ToHexString(ed.PublicKey) },
            { "did/pub/Ed25519/sigAuth/", Convert.ToHexString(ed.PublicKey) },
            { "did/pub/Ed25519/veriKey/hex", Convert.ToHexString(ed.PublicKey[..31]) },
            { "did/pub/Multikey/veriKey/hex", Convert.ToHexString(Multicodec.Prefix(0x1234, new byte[32])) },
            { "did/pub/Secp256k1/veriKey/hex", Convert.ToHexString(offCurve) },
        };
    }

    [Theory]
    [MemberData(nameof(UnpublishableKeyAttributes))]
    public async Task Update_PubAttributeTheResolverWouldNotPublish_ThrowsBeforeAnyRpc(string name, string valueHex)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (signer, address) = NewActor();

        var act = () => MethodFor(chain).UpdateAsync($"did:ethr:sepolia:{address}", new DidEthrUpdateOptions
        {
            ControllerKey = signer,
            AddAttributes = [new DidEthrAttribute { Name = name, Value = Convert.FromHexString(valueHex) }],
        });

        await act.Should().ThrowAsync<ArgumentException>(name);
        chain.CurrentBlockNumber.Should().Be(0, "nothing may be broadcast");
    }

    [Fact]
    public async Task Update_PubAttributeInsideTheGrammar_LandsAndAppears()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (signer, address) = NewActor();
        using var key = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var did = $"did:ethr:sepolia:{address}";
        var method = MethodFor(chain);

        var result = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = signer,
            AddAttributes = [new DidEthrAttribute { Name = "did/pub/Ed25519/sigAuth/hex", Value = key.PublicKey }],
        });

        chain.CurrentBlockNumber.Should().Be(1);
        result.DidDocument.VerificationMethod!.Should().ContainSingle(vm => vm.PublicKeyMultibase == key.MultibasePublicKey);
        (await method.ResolveAsync(did)).DidDocument!.VerificationMethod!
            .Should().ContainSingle(vm => vm.PublicKeyMultibase == key.MultibasePublicKey);
    }

    /// <summary>Revocation stays unrestricted, so an attribute published by another tool can be removed.</summary>
    [Fact]
    public async Task Update_RemoveAttributes_RevokesAnOutOfGrammarAttribute()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        using var key = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        const string name = "did/pub/Ed25519/sigAuth/he-x";
        var method = await PublishRawAttributeAsync(chain, owner, address, name, key.PublicKey);
        var blockBefore = chain.CurrentBlockNumber;

        await method.UpdateAsync($"did:ethr:sepolia:{address}", new DidEthrUpdateOptions
        {
            ControllerKey = new KeyPairSigner(owner, new DefaultCryptoProvider()),
            RemoveAttributes = [new DidEthrAttribute { Name = name, Value = key.PublicKey }],
        });

        chain.CurrentBlockNumber.Should().Be(blockBefore + 1, "the revocation is sent");
    }

    /// <summary>
    /// The zero owner deactivates the DID, which then resolves with no keys or services, so additions
    /// in the same Update were mined and never appeared (round-8 review). They are refused before any
    /// RPC, in every spelling the transaction builder accepts: the first check compared the text with
    /// "0x000…000", so an unprefixed owner still mined two blocks (PR #167 review 2).
    /// </summary>
    public static TheoryData<string, string> ZeroOwnerSpellingsAndAdditions()
    {
        var data = new TheoryData<string, string>();
        foreach (var spelling in new[] { "0x" + new string('0', 40), "0X" + new string('0', 40), new string('0', 40) })
            foreach (var addition in new[] { "attribute", "service", "delegate" })
                data.Add(spelling, addition);
        return data;
    }

    [Theory]
    [MemberData(nameof(ZeroOwnerSpellingsAndAdditions))]
    public async Task Update_AdditionsWithTheZeroOwner_ThrowBeforeAnyRpc(string zeroOwner, string addition)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var factory = Substitute.For<IEthereumRpcClientFactory>();
        factory.GetOrCreate(Arg.Any<EthereumNetworkConfig>()).Returns(chain);
        var method = new DidEthrMethod(factory,
            [KnownNetworks.Sepolia with { RpcUrl = "http://emulated.local" }], new DefaultKeyGenerator());
        var (signer, address) = NewActor();
        var (_, delegateAddress) = NewActor();
        using var key = new DefaultKeyGenerator().Generate(KeyType.Ed25519);

        var act = () => method.UpdateAsync($"did:ethr:sepolia:{address}", new DidEthrUpdateOptions
        {
            ControllerKey = signer,
            NewOwnerAddress = zeroOwner,
            AddAttributes = addition == "attribute"
                ? [new DidEthrAttribute { Name = "did/pub/Ed25519/veriKey/hex", Value = key.PublicKey }] : null,
            AddServices = addition == "service"
                ? [new DidEthrServiceAttribute { ServiceType = "Hub", ServiceEndpoint = "https://hub.example" }] : null,
            AddDelegates = addition == "delegate"
                ? [new DidEthrDelegate { DelegateType = "sigAuth", DelegateAddress = delegateAddress, Validity = TimeSpan.FromDays(1) }] : null,
        });

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*zero address*");
        factory.DidNotReceiveWithAnyArgs().GetOrCreate(default!);
        chain.CurrentBlockNumber.Should().Be(0, "nothing may be broadcast");
    }

    [Theory]
    [InlineData("0x0000000000000000000000000000000000000000")]
    [InlineData("0000000000000000000000000000000000000000")]
    public async Task Update_ZeroOwnerAlone_StillDeactivates(string zeroOwner)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (signer, address) = NewActor();
        var did = $"did:ethr:sepolia:{address}";
        var method = MethodFor(chain);

        await method.UpdateAsync(did, new DidEthrUpdateOptions { ControllerKey = signer, NewOwnerAddress = zeroOwner });

        (await method.ResolveAsync(did)).DocumentMetadata!.Deactivated.Should().BeTrue();
    }

    [Fact]
    public async Task Update_UnprefixedNonZeroOwnerWithAService_Lands()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (signer, address) = NewActor();
        var (_, newOwner) = NewActor();
        var did = $"did:ethr:sepolia:{address}";
        var method = MethodFor(chain);

        await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = signer,
            NewOwnerAddress = newOwner[2..],
            AddServices = [new DidEthrServiceAttribute { ServiceType = "Hub", ServiceEndpoint = "https://hub.example" }],
        });

        chain.CurrentBlockNumber.Should().Be(2);
        var resolved = await method.ResolveAsync(did);
        resolved.DocumentMetadata!.Deactivated.Should().NotBe(true);
        resolved.DidDocument!.Service.Should().ContainSingle().Which.Type.Should().Be("Hub");
    }

    /// <summary>
    /// The registry counts whole seconds, so a validity under one second was sent as 0 and the entry
    /// was expired on arrival: mined and never shown (round-8 review). It is refused before any RPC.
    /// </summary>
    [Theory]
    [InlineData(999)]
    [InlineData(500)]
    [InlineData(1)]
    public async Task Update_SubSecondValidity_ThrowsBeforeAnyRpc(int validityMs)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (signer, address) = NewActor();
        using var key = new DefaultKeyGenerator().Generate(KeyType.Ed25519);

        var act = () => MethodFor(chain).UpdateAsync($"did:ethr:sepolia:{address}", new DidEthrUpdateOptions
        {
            ControllerKey = signer,
            AddAttributes =
            [
                new DidEthrAttribute
                {
                    Name = "did/pub/Ed25519/veriKey/hex", Value = key.PublicKey, Validity = TimeSpan.FromMilliseconds(validityMs),
                },
            ],
        });

        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*at least one second*");
        chain.CurrentBlockNumber.Should().Be(0);
    }

    /// <summary>
    /// Pins a resolution output change from the TryBuildKeyMethod refactor: a key attribute the builder
    /// drops no longer adds its suite's @context, which follows the PRD rule that @context is computed
    /// from the verification methods present (round-8 review).
    /// </summary>
    [Theory]
    [InlineData("did/pub/Ed25519/veriKey/hex", "https://w3id.org/security/suites/ed25519-2020/v1", 31)]
    [InlineData("did/pub/X25519/enc/hex", "https://w3id.org/security/suites/x25519-2020/v1", 31)]
    [InlineData("did/pub/Multikey/veriKey/hex", "https://w3id.org/security/multikey/v1", 1)]
    [InlineData("did/pub/Secp256k1/veriKey/hex", "https://w3id.org/security/v2", 1)]
    public async Task DroppedKeyAttribute_AddsNoSuiteContext(string name, string context, int length)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var (owner, address) = NewRawActor();
        var method = await PublishRawAttributeAsync(chain, owner, address, name, new byte[length]);

        var resolved = await method.ResolveAsync($"did:ethr:sepolia:{address}");

        resolved.DidDocument!.VerificationMethod!.Should().ContainSingle("only #controller");
        resolved.DidDocument.Context!.OfType<string>().Should().NotContain(context);
    }
}
