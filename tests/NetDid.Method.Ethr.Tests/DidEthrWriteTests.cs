using System.Numerics;
using AwesomeAssertions;
using NetCrypto;
using NetDid.Core.Exceptions;
using NetDid.Core.Model;
using NetDid.Method.Ethr.Crypto;
using NetDid.Method.Ethr.Deployment;
using NetDid.Method.Ethr.Emulator;
using NetDid.Method.Ethr.Erc1056;
using NetDid.Method.Ethr.Rpc;
using NSubstitute;
using Xunit;

namespace NetDid.Method.Ethr.Tests;

/// <summary>
/// The did:ethr Update/Deactivate write path (issue #107), driven through the emulator:
/// every transaction below is genuinely RLP-encoded, EIP-155-signed via the NetCrypto
/// <see cref="IRecoverableDigestSigner"/> seam, sender-recovered with real ecrecover, and
/// executed against the transcribed ERC-1056 semantics. The negative-state matrix was
/// designed before the implementation (tasks/lessons.md).
/// </summary>
public class DidEthrWriteTests
{
    private const string Registry = "0x03d5003bf0e79c5f5223588f347eba39afbc3818";

    private sealed record Actor(KeyPair KeyPair, KeyPairSigner Signer, string Address);

    private static Actor NewActor()
    {
        var pair = new DefaultKeyGenerator().Generate(KeyType.Secp256k1);
        return new Actor(
            pair,
            new KeyPairSigner(pair, new DefaultCryptoProvider()),
            EthereumAddress.FromCompressedPublicKey(pair.PublicKey).ToLowerInvariant());
    }

    private static EthereumNetworkConfig Network(bool legacyNonce = false)
        => KnownNetworks.Sepolia with { RpcUrl = "http://emulated.local", LegacyNonce = legacyNonce };

    private static DidEthrMethod MethodFor(IEthereumRpcClient client, bool legacyNonce = false)
        => new(new SingleNetworkRpcFactory("sepolia", client), [Network(legacyNonce)],
            new DefaultKeyGenerator());

    [Theory]
    [InlineData("DID:ethr", "sepolia", false)]
    [InlineData("DID:ethr", "sepolia", true)]
    [InlineData("did:ETHR", "sepolia", false)]
    [InlineData("did:ETHR", "sepolia", true)]
    [InlineData("DID:ETHR", "sepolia", false)]
    [InlineData("DID:ETHR", "sepolia", true)]
    [InlineData("did:ethr", "sepolia?", false)]
    [InlineData("did:ethr", "sepolia?", true)]
    public async Task Issue160_WriteRejectsAnInvalidDidBeforeRpcOrSigning(
        string didPrefix, string networkName, bool deactivate)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var factory = Substitute.For<IEthereumRpcClientFactory>();
        factory.GetOrCreate(Arg.Any<EthereumNetworkConfig>()).Returns(chain);
        var signer = Substitute.For<IRecoverableDigestSigner>();
        signer.KeyType.Returns(owner.Signer.KeyType);
        signer.PublicKey.Returns(owner.Signer.PublicKey);
        signer.SignDigestAsync(default, default).ReturnsForAnyArgs(call =>
            owner.Signer.SignDigestAsync(call.Arg<ReadOnlyMemory<byte>>(), call.Arg<CancellationToken>()));
        var method = new DidEthrMethod(factory, [Network() with { Name = networkName }], new DefaultKeyGenerator());
        var did = $"{didPrefix}:{networkName}:{owner.Address}";

        var resolution = await method.ResolveAsync(did);
        var write = () => WriteWithDidAsync(method, did, signer, deactivate);

        resolution.ResolutionMetadata.Error.Should().Be("invalidDid");
        (await write.Should().ThrowAsync<ArgumentException>()).Which.ParamName.Should().Be("did");
        factory.DidNotReceiveWithAnyArgs().GetOrCreate(default!);
        await signer.DidNotReceiveWithAnyArgs().SignDigestAsync(default, default);
        chain.CurrentBlockNumber.Should().Be(0);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Issue160_WriteAcceptsAValidDidWithAChecksummedAddress(bool deactivate)
    {
        var chain = new EmulatedEthereumChain(Registry);
        var testKey = new byte[32];
        testKey[^1] = 1;
        var pair = new DefaultKeyGenerator().FromPrivateKey(KeyType.Secp256k1, testKey);
        var signer = new KeyPairSigner(pair, new DefaultCryptoProvider());
        var method = MethodFor(chain);
        var checksummedAddress = EthereumAddress.FromCompressedPublicKey(pair.PublicKey);
        checksummedAddress.Should().Be("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
        var did = $"did:ethr:sepolia:{checksummedAddress}";

        await WriteWithDidAsync(method, did, signer, deactivate);
        var resolution = await method.ResolveAsync(did);

        chain.CurrentBlockNumber.Should().Be(1);
        resolution.ResolutionMetadata.Error.Should().BeNull();
        (resolution.DocumentMetadata!.Deactivated == true).Should().Be(deactivate);
    }

    private static Task WriteWithDidAsync(
        DidEthrMethod method, string did, IRecoverableDigestSigner signer, bool deactivate)
        => deactivate
            ? method.DeactivateAsync(did, new DidEthrDeactivateOptions { ControllerKey = signer })
            : method.UpdateAsync(did, new DidEthrUpdateOptions
            {
                ControllerKey = signer,
                AddServices =
                [
                    new DidEthrServiceAttribute
                    {
                        ServiceType = "MessagingService",
                        ServiceEndpoint = "https://hub.example.com/messages",
                    },
                ],
            });

    // ── Update: direct path ──────────────────────────────────────────────────

    [Fact]
    public async Task Update_AddServiceAndDelegate_LandsOnChainAndResolves()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var delegateActor = NewActor();
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{owner.Address}";

        var result = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = owner.Signer,
            AddServices   =
            [
                new DidEthrServiceAttribute
                {
                    ServiceType     = "MessagingService",
                    ServiceEndpoint = "https://hub.example.com/messages",
                },
            ],
            AddDelegates =
            [
                new DidEthrDelegate
                {
                    DelegateType    = "sigAuth",
                    DelegateAddress = delegateActor.Address,
                    Validity        = TimeSpan.FromDays(30),
                },
            ],
        });

        result.DidDocument.VerificationMethod!.Should().HaveCount(2);
        result.DidDocument.Service.Should().ContainSingle()
            .Which.Type.Should().Be("MessagingService");
        result.AuthorizationChange.Should().Be(AuthorizationChangeStatus.Unchanged,
            "delegates and services never gain did:ethr update authority");
        result.UpdateKeyChange.Should().Be(AuthorizationChangeStatus.Unchanged);
        result.RevealedUpdateKeys.Should().Equal(owner.Address);
        result.EffectiveUpdateKeys.Should().Equal(owner.Address);

        var hashes = (IReadOnlyList<string>)result.Artifacts!["transactions"];
        hashes.Should().HaveCount(2);
        foreach (var hash in hashes)
            (await chain.GetTransactionReceiptAsync(hash))!.Succeeded.Should().BeTrue();

        // The write is on-chain, not just in the returned document.
        (await method.ResolveAsync(did)).DidDocument!.Service.Should().ContainSingle();
    }

    [Fact]
    public async Task Update_RemoveServiceAndRevokeDelegate_DropThemFromTheDocument()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var delegateActor = NewActor();
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{owner.Address}";
        var service = new DidEthrServiceAttribute
        {
            ServiceType     = "MessagingService",
            ServiceEndpoint = "https://hub.example.com/messages",
        };

        await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = owner.Signer,
            AddServices   = [service],
            AddDelegates  =
            [
                new DidEthrDelegate
                {
                    DelegateType = "veriKey", DelegateAddress = delegateActor.Address,
                    Validity = TimeSpan.FromDays(30),
                },
            ],
        });

        var result = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey   = owner.Signer,
            RemoveServices  = [service],
            RevokeDelegates =
            [
                // Validity is irrelevant for a revocation and stays at its default.
                new DidEthrDelegate { DelegateType = "veriKey", DelegateAddress = delegateActor.Address },
            ],
        });

        result.DidDocument.Service.Should().BeNull();
        result.DidDocument.VerificationMethod!.Should().HaveCount(1);
    }

    [Fact]
    public async Task Update_ChangeOwner_RunsLast_AndReportsTheNewAuthority()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var newOwner = NewActor();
        var delegateActor = NewActor();
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{owner.Address}";

        var result = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey   = owner.Signer,
            NewOwnerAddress = newOwner.Address,
            AddDelegates    =
            [
                new DidEthrDelegate
                {
                    DelegateType = "sigAuth", DelegateAddress = delegateActor.Address,
                    Validity = TimeSpan.FromDays(30),
                },
            ],
        });

        // Both landed — possible only because the owner change was submitted LAST
        // (the old key loses authority the moment changeOwner executes).
        result.DidDocument.VerificationMethod!.Should().HaveCount(2);
        result.DidDocument.VerificationMethod!
            .Single(v => v.Id.EndsWith("#controller"))
            .BlockchainAccountId!.ToLowerInvariant().Should().Contain(newOwner.Address[2..]);
        result.AuthorizationChange.Should().Be(AuthorizationChangeStatus.Changed);
        result.UpdateKeyChange.Should().Be(AuthorizationChangeStatus.Changed);
        result.RevealedUpdateKeys.Should().Equal(owner.Address);
        result.EffectiveUpdateKeys.Should().Equal(newOwner.Address);

        // The old key has genuinely lost update authority.
        await method.Invoking(m => m.UpdateAsync(did, new DidEthrUpdateOptions
            {
                ControllerKey = owner.Signer,
                AddServices   =
                [
                    new DidEthrServiceAttribute
                    {
                        ServiceType = "X", ServiceEndpoint = "https://x.example",
                    },
                ],
            }))
            .Should().ThrowAsync<EthereumInteractionException>()
            .WithMessage("*is not the current owner*");
    }

    [Fact]
    public async Task Update_RawAttribute_PublishesFullKeyMaterial()
    {
        // The did/pub/… attribute path (PRD §8.5): unlike the implicit
        // blockchainAccountId VM, this publishes extractable key bytes.
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        using var edKey = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{owner.Address}";
        var attribute = new DidEthrAttribute
        {
            Name  = "did/pub/Ed25519/veriKey/base64",
            Value = edKey.PublicKey,
        };

        var result = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = owner.Signer,
            AddAttributes = [attribute],
        });

        var vm = result.DidDocument.VerificationMethod!.Should().HaveCount(2).And.Subject
            .Single(v => v.Type == "Ed25519VerificationKey2020");
        vm.PublicKeyMultibase.Should().NotBeNull();

        var removed = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey    = owner.Signer,
            RemoveAttributes = [attribute],
        });
        removed.DidDocument.VerificationMethod!.Should().HaveCount(1);
    }

    // ── Update: meta-transaction path ────────────────────────────────────────

    [Fact]
    public async Task Update_MetaTransaction_RelayerPays_ControllerNeverFunded()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var relayer = NewActor();
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{owner.Address}";

        var result = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey      = owner.Signer,
            UseMetaTransaction = true,
            Relayer            = relayer.Signer,
            AddServices        =
            [
                new DidEthrServiceAttribute
                {
                    ServiceType = "Hub", ServiceEndpoint = "https://hub.example",
                },
            ],
        });

        result.DidDocument.Service.Should().ContainSingle();

        // The relayer's account carried the transaction; the controller's did nothing.
        (await chain.GetTransactionCountAsync(relayer.Address)).Should().Be(1);
        (await chain.GetTransactionCountAsync(owner.Address)).Should().Be(0);

        // And the contract meta-nonce advanced for the controller (modern generation).
        var nonceWord = await chain.CallAsync(
            Registry, Erc1056TransactionBuilder.NonceCalldata(owner.Address));
        Convert.ToUInt64(nonceWord[2..], 16).Should().Be(1);
    }

    [Fact]
    public async Task Update_MetaTransaction_OnLegacyChain_UsesTheIdentityNonceForAttributes()
    {
        var chain = new EmulatedEthereumChain(Registry, legacyNonce: true);
        var identity = NewActor();
        var newOwner = NewActor();
        var relayer = NewActor();
        var method = MethodFor(chain, legacyNonce: true);
        var did = $"did:ethr:sepolia:{identity.Address}";

        // Meta owner change while owner == identity: nonce[identity] 0 → 1 on this generation.
        await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey      = identity.Signer,
            UseMetaTransaction = true,
            Relayer            = relayer.Signer,
            NewOwnerAddress    = newOwner.Address,
        });

        // Meta ATTRIBUTE op signed by the NEW owner. On the legacy generation the preimage
        // must be built over nonce[identity] (= 1), not nonce[signer] (= 0); the emulator's
        // transcribed contract enforces exactly that, so success proves the right nonce key.
        // Attribute ops stay single-use here because the slot they read is the slot
        // checkSignature increments.
        var result = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey      = newOwner.Signer,
            UseMetaTransaction = true,
            Relayer            = relayer.Signer,
            AddServices        =
            [
                new DidEthrServiceAttribute
                {
                    ServiceType = "Hub", ServiceEndpoint = "https://legacy.example",
                },
            ],
        });

        result.DidDocument.Service.Should().ContainSingle();
    }

    [Fact]
    public async Task Update_MetaTransaction_OnLegacyChain_RefusesOwnerAndDelegateOpsAfterATransfer()
    {
        // The legacy registry increments nonce[identity] but its changeOwner/addDelegate/
        // revokeDelegate preimages READ nonce[identityOwner]. Once those diverge the preimage
        // nonce never moves, so the signed calldata replays FOREVER — demonstrated against
        // real v0.0.3 bytecode. Refuse to mint such a signature.
        var chain = new EmulatedEthereumChain(Registry, legacyNonce: true);
        var identity = NewActor();
        var newOwner = NewActor();
        var relayer = NewActor();
        var delegateActor = NewActor();
        var method = MethodFor(chain, legacyNonce: true);
        var did = $"did:ethr:sepolia:{identity.Address}";

        await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey      = identity.Signer,
            UseMetaTransaction = true,
            Relayer            = relayer.Signer,
            NewOwnerAddress    = newOwner.Address,
        });

        await method.Invoking(m => m.UpdateAsync(did, new DidEthrUpdateOptions
            {
                ControllerKey      = newOwner.Signer,
                UseMetaTransaction = true,
                Relayer            = relayer.Signer,
                AddDelegates       =
                [
                    new DidEthrDelegate
                    {
                        DelegateType = "sigAuth", DelegateAddress = delegateActor.Address,
                        Validity = TimeSpan.FromMinutes(1),
                    },
                ],
            }))
            .Should().ThrowAsync<EthereumInteractionException>()
            .WithMessage("*replayable indefinitely*");

        // The same operation submitted DIRECTLY is unaffected — no signature to replay.
        var direct = await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = newOwner.Signer,
            AddDelegates  =
            [
                new DidEthrDelegate
                {
                    DelegateType = "sigAuth", DelegateAddress = delegateActor.Address,
                    Validity = TimeSpan.FromDays(1),
                },
            ],
        });
        direct.DidDocument.VerificationMethod!.Should().HaveCount(2);
    }

    // ── Deactivate ───────────────────────────────────────────────────────────

    [Fact]
    public async Task Deactivate_Direct_ResolvesAsDeactivated()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{owner.Address}";

        var result = await method.DeactivateAsync(did, new DidEthrDeactivateOptions
        {
            ControllerKey = owner.Signer,
        });

        result.Success.Should().BeTrue();
        ((IReadOnlyList<string>)result.Artifacts!["transactions"]).Should().HaveCount(1);

        var resolved = await method.ResolveAsync(did);
        resolved.DocumentMetadata!.Deactivated.Should().BeTrue();
        resolved.DidDocument!.VerificationMethod.Should().BeNull("the document is stripped");
    }

    [Fact]
    public async Task Deactivate_MetaTransaction_ViaRelayer()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var relayer = NewActor();
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{owner.Address}";

        var result = await method.DeactivateAsync(did, new DidEthrDeactivateOptions
        {
            ControllerKey      = owner.Signer,
            UseMetaTransaction = true,
            Relayer            = relayer.Signer,
        });

        result.Success.Should().BeTrue();
        (await method.ResolveAsync(did)).DocumentMetadata!.Deactivated.Should().BeTrue();
    }

    // ── Negative matrix ──────────────────────────────────────────────────────

    [Fact]
    public async Task Update_WithNoOperations_ThrowsBeforeAnyRpc()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();

        await MethodFor(chain)
            .Invoking(m => m.UpdateAsync($"did:ethr:sepolia:{owner.Address}",
                new DidEthrUpdateOptions { ControllerKey = owner.Signer }))
            .Should().ThrowAsync<ArgumentException>()
            .WithMessage("*at least one operation*");

        chain.CurrentBlockNumber.Should().Be(0, "nothing may be broadcast");
    }

    [Fact]
    public async Task Update_ByNonOwner_FailsPreFlight_BroadcastingNothing()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var attacker = NewActor();

        await MethodFor(chain)
            .Invoking(m => m.UpdateAsync($"did:ethr:sepolia:{owner.Address}",
                new DidEthrUpdateOptions
                {
                    ControllerKey = attacker.Signer,
                    AddServices   =
                    [
                        new DidEthrServiceAttribute
                        {
                            ServiceType = "X", ServiceEndpoint = "https://x.example",
                        },
                    ],
                }))
            .Should().ThrowAsync<EthereumInteractionException>()
            .WithMessage("*is not the current owner*");

        chain.CurrentBlockNumber.Should().Be(0, "the pre-flight must fail before any broadcast");
        (await chain.GetTransactionCountAsync(attacker.Address)).Should().Be(0);
    }

    [Fact]
    public async Task Update_MetaTransactionWithoutRelayer_Throws()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();

        await MethodFor(chain)
            .Invoking(m => m.UpdateAsync($"did:ethr:sepolia:{owner.Address}",
                new DidEthrUpdateOptions
                {
                    ControllerKey      = owner.Signer,
                    UseMetaTransaction = true,
                    AddServices        =
                    [
                        new DidEthrServiceAttribute
                        {
                            ServiceType = "X", ServiceEndpoint = "https://x.example",
                        },
                    ],
                }))
            .Should().ThrowAsync<ArgumentException>()
            .WithMessage("*Relayer*");
    }

    [Fact]
    public async Task Update_WithNonSecp256k1Key_Throws()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        using var edKey = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        using var edSigner = new KeyPairSigner(edKey, new DefaultCryptoProvider());

        await MethodFor(chain)
            .Invoking(m => m.UpdateAsync($"did:ethr:sepolia:{owner.Address}",
                new DidEthrUpdateOptions
                {
                    ControllerKey = edSigner,
                    AddServices   =
                    [
                        new DidEthrServiceAttribute
                        {
                            ServiceType = "X", ServiceEndpoint = "https://x.example",
                        },
                    ],
                }))
            .Should().ThrowAsync<ArgumentException>()
            .WithMessage("*Secp256k1*");
    }

    [Fact]
    public async Task Update_WithNonPositiveValidity_ThrowsBeforeAnyRpc()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();

        await MethodFor(chain)
            .Invoking(m => m.UpdateAsync($"did:ethr:sepolia:{owner.Address}",
                new DidEthrUpdateOptions
                {
                    ControllerKey = owner.Signer,
                    AddDelegates  =
                    [
                        new DidEthrDelegate
                        {
                            DelegateType = "sigAuth", DelegateAddress = owner.Address,
                            Validity = TimeSpan.Zero,
                        },
                    ],
                }))
            .Should().ThrowAsync<ArgumentException>()
            .WithMessage("*Validity must be positive*");

        chain.CurrentBlockNumber.Should().Be(0);
    }

    [Theory]
    [InlineData("not a uri")]
    [InlineData("123")]
    public async Task Issue145_Update_UnrepresentableServiceEndpoint_ThrowsBeforeAnyRpc(string endpoint)
    {
        // The resolver drops a service whose value is neither a URI nor a JSON map or set of
        // them (DID Core §5.4), so writing one would publish a service nobody can resolve.
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();

        var act = () => MethodFor(chain).UpdateAsync($"did:ethr:sepolia:{owner.Address}",
            new DidEthrUpdateOptions
            {
                ControllerKey = owner.Signer,
                AddServices   = [new DidEthrServiceAttribute { ServiceType = "X", ServiceEndpoint = endpoint }],
            });

        await act.Should().ThrowAsync<ArgumentException>();
        chain.CurrentBlockNumber.Should().Be(0, "nothing may be broadcast");
    }

    [Fact]
    public async Task Issue145_Control_UpdateWithJsonMapServiceEndpoint_ResolvesAsAMap()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();

        var result = await MethodFor(chain).UpdateAsync($"did:ethr:sepolia:{owner.Address}",
            new DidEthrUpdateOptions
            {
                ControllerKey = owner.Signer,
                AddServices   =
                [
                    new DidEthrServiceAttribute
                    {
                        ServiceType = "Messaging", ServiceEndpoint = """{"uri":"https://hub.example"}""",
                    },
                ],
            });

        result.DidDocument.Service.Should().ContainSingle()
            .Which.ServiceEndpoint.IsMap.Should().BeTrue();
    }

    [Fact]
    public async Task Issue145_Update_ServiceTypeOutsideReferenceGrammar_ThrowsBeforeAnyRpc()
    {
        // ethr-did-resolver only adds did/svc/<\w+> names, so this service would never resolve.
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();

        var act = () => MethodFor(chain).UpdateAsync($"did:ethr:sepolia:{owner.Address}",
            new DidEthrUpdateOptions
            {
                ControllerKey = owner.Signer,
                AddServices   = [new DidEthrServiceAttribute { ServiceType = "Linked-Domains", ServiceEndpoint = "https://x.example" }],
            });

        await act.Should().ThrowAsync<ArgumentException>();
        chain.CurrentBlockNumber.Should().Be(0, "nothing may be broadcast");
    }

    public static TheoryData<string, byte[]> Issue145UnresolvableServiceAttributes => new()
    {
        { "did/svc/X", "not a uri"u8.ToArray() },
        { "did/svc/X", [.. "https://a.example/"u8.ToArray(), 0xED, 0xA0, 0x80] },
        { "did/svc/Linked-Domains", "https://a.example"u8.ToArray() },
    };

    [Theory]
    [MemberData(nameof(Issue145UnresolvableServiceAttributes))]
    public async Task Issue145_Update_RawServiceAttributeTheResolverWouldDrop_ThrowsBeforeAnyRpc(string name, byte[] value)
    {
        // F9: AddAttributes is the raw path, but a did/svc/ name is still a service and must meet
        // the same rules as AddServices.
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();

        var act = () => MethodFor(chain).UpdateAsync($"did:ethr:sepolia:{owner.Address}",
            new DidEthrUpdateOptions
            {
                ControllerKey = owner.Signer,
                AddAttributes = [new DidEthrAttribute { Name = name, Value = value }],
            });

        await act.Should().ThrowAsync<ArgumentException>();
        chain.CurrentBlockNumber.Should().Be(0, "nothing may be broadcast");
    }

    [Fact]
    public async Task Issue145_Update_NullServiceEndpoint_ThrowsBeforeAnyRpc()
    {
        // Final adversarial pass: a null endpoint leaked a raw ArgumentNullException (parameter 's')
        // from Encoding.UTF8.GetBytes.
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();

        var act = () => MethodFor(chain).UpdateAsync($"did:ethr:sepolia:{owner.Address}",
            new DidEthrUpdateOptions
            {
                ControllerKey = owner.Signer,
                AddServices   = [new DidEthrServiceAttribute { ServiceType = "X", ServiceEndpoint = null! }],
            });

        (await act.Should().ThrowAsync<ArgumentException>())
            .Which.Should().NotBeOfType<ArgumentNullException>();
        chain.CurrentBlockNumber.Should().Be(0, "nothing may be broadcast");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Issue145_Update_ServiceEndpointWithUnpairedSurrogate_ThrowsBeforeAnyRpc(bool add)
    {
        // Encoding.UTF8 silently replaces an unpaired surrogate with EF BF BD, so this used to
        // write (or revoke) a different endpoint on-chain than the caller supplied.
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        DidEthrServiceAttribute[] services =
        [
            new DidEthrServiceAttribute
            {
                ServiceType = "X", ServiceEndpoint = "https://x.example/\uD800",
            },
        ];

        var act = () => MethodFor(chain).UpdateAsync($"did:ethr:sepolia:{owner.Address}",
            new DidEthrUpdateOptions
            {
                ControllerKey  = owner.Signer,
                AddServices    = add ? services : null,
                RemoveServices = add ? null : services,
            });

        // Same convention as a null collection entry: ParamName "options", collection in the message.
        await act.Should().ThrowAsync<ArgumentException>().WithMessage(add
            ? "*AddServices*unpaired UTF-16 surrogate*"
            : "*RemoveServices*unpaired UTF-16 surrogate*");
        chain.CurrentBlockNumber.Should().Be(0, "nothing may be broadcast");
    }

    [Fact]
    public async Task Update_MidBatchRevert_ReportsLandedOperations()
    {
        // Hostile world change between operations: after the first transaction lands,
        // the owner is hijacked out-of-band, so the second reverts. The failure must
        // name what landed and what did not — no silent partial success.
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var attacker = NewActor();
        var delegateActor = NewActor();
        var did = $"did:ethr:sepolia:{owner.Address}";

        var sends = 0;
        var hijacking = new InterceptingRpcClient(chain)
        {
            BeforeSendRawTransaction = async () =>
            {
                if (++sends == 2)
                {
                    // The "world" moves the identity to the attacker between our txs
                    // (signed by the still-current owner, exactly like a racing wallet).
                    await SendDirectAsync(chain, owner,
                        Erc1056TransactionBuilder.ChangeOwner(owner.Address, attacker.Address)
                            .DirectCalldata);
                }
            },
        };

        var act = () => MethodFor(hijacking).UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = owner.Signer,
            AddServices   =
            [
                new DidEthrServiceAttribute
                {
                    ServiceType = "Hub", ServiceEndpoint = "https://hub.example",
                },
            ],
            AddDelegates =
            [
                new DidEthrDelegate
                {
                    DelegateType = "sigAuth", DelegateAddress = delegateActor.Address,
                    Validity = TimeSpan.FromDays(1),
                },
            ],
        });

        var thrown = (await act.Should().ThrowAsync<EthereumInteractionException>())
            .WithMessage("*after confirming 1 of 2 transactions*")
            .Which;
        thrown.Data[DidEthrMethod.LandedTransactionsKey].Should().BeOfType<string[]>()
            .Which.Should().ContainSingle();
        thrown.Data[DidEthrMethod.InFlightTransactionsKey].Should().BeOfType<string[]>()
            .Which.Should().ContainSingle(
                "the second eth_sendRawTransaction call failed without a receipt");
    }

    [Fact]
    public async Task Update_ReceiptNeverArrives_FailsOnTheWriteDeadline()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        // The deadline fires from the test while the pipeline waits between receipt polls,
        // after the broadcast: a wall-clock deadline raced signing and pre-flight, and cost
        // two real seconds per run.
        var clock = new DeferredClock(TimeSpan.FromMinutes(1));
        var receiptPolled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var blackHole = new InterceptingRpcClient(chain)
        {
            SwallowReceipts = true,
            BeforeReceipt = () => receiptPolled.TrySetResult(),
        };
        var method = MethodFor(blackHole);
        method.WriteDeadline = clock.Budget;
        method.WriteTimeProvider = clock;

        var run = method.UpdateAsync($"did:ethr:sepolia:{owner.Address}",
            new DidEthrUpdateOptions
            {
                ControllerKey = owner.Signer,
                AddServices   =
                [
                    new DidEthrServiceAttribute
                    {
                        ServiceType = "X", ServiceEndpoint = "https://x.example",
                    },
                ],
            });
        await receiptPolled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        run.IsCompleted.Should().BeFalse("the write must be waiting for a receipt");
        clock.DeliverDeadline();

        Func<Task> finish = () => run.WaitAsync(TimeSpan.FromSeconds(5));
        var thrown = (await finish.Should().ThrowAsync<EthereumInteractionException>())
            .WithMessage("*write deadline*may still confirm*")
            .Which;
        thrown.Data[DidEthrMethod.LandedTransactionsKey].Should().BeOfType<string[]>()
            .Which.Should().BeEmpty();
        thrown.Data[DidEthrMethod.InFlightTransactionsKey].Should().BeOfType<string[]>()
            .Which.Should().ContainSingle();
    }

    [Fact]
    public async Task Update_CallerCancellation_PropagatesAsCancellation()
    {
        var chain = new EmulatedEthereumChain(Registry);
        var owner = NewActor();
        var blackHole = new InterceptingRpcClient(chain) { SwallowReceipts = true };
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(600));

        await MethodFor(blackHole)
            .Invoking(m => m.UpdateAsync($"did:ethr:sepolia:{owner.Address}",
                new DidEthrUpdateOptions
                {
                    ControllerKey = owner.Signer,
                    AddServices   =
                    [
                        new DidEthrServiceAttribute
                        {
                            ServiceType = "X", ServiceEndpoint = "https://x.example",
                        },
                    ],
                }, cts.Token))
            .Should().ThrowAsync<OperationCanceledException>();
    }

    // ── DeployAsync against the emulator ─────────────────────────────────────

    [Fact]
    public async Task DeployAsync_OnARecognizingChain_YieldsAWorkingRegistry()
    {
        var chain = new EmulatedEthereumChain(Registry);
        chain.RecognizeDeployableRegistry(
            Erc1056Registry.ModernCreationBytecode.ToArray(), legacyNonce: false);
        var deployer = NewActor();

        var deployed = await Erc1056Registry.DeployAsync(chain, deployer.Signer, chainId: 11155111);

        deployed.Should().StartWith("0x").And.HaveLength(42);
        var owner = await chain.CallAsync(deployed, Erc1056Calls.IdentityOwner(deployer.Address));
        owner.Should().EndWith(deployer.Address[2..]);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private static async Task SendDirectAsync(
        EmulatedEthereumChain chain, Actor sender, string calldataHex)
    {
        var tx = new Transactions.EthereumTransaction
        {
            Nonce    = await chain.GetTransactionCountAsync(sender.Address),
            GasPrice = 1_000_000_000,
            GasLimit = 100_000,
            To       = Registry,
            Data     = Convert.FromHexString(calldataHex[2..]),
            ChainId  = 11155111,
        };
        var signature = await sender.Signer.SignDigestAsync(tx.SigningDigest());
        await chain.SendRawTransactionAsync(
            tx.EncodeSigned(signature.Signature64, signature.RecoveryId));
    }

    /// <summary>Pass-through RPC decorator with hostile hooks for failure-mode tests.</summary>
    private sealed class InterceptingRpcClient(EmulatedEthereumChain inner) : IEthereumRpcClient
    {
        public Func<Task>? BeforeSendRawTransaction { get; init; }
        public Action? BeforeReceipt { get; init; }
        public bool SwallowReceipts { get; init; }

        public Task<string> CallAsync(string to, string data, CancellationToken ct = default)
            => inner.CallAsync(to, data, ct);
        public Task<IReadOnlyList<EthereumLogEntry>> GetLogsAsync(EthereumLogFilter filter, CancellationToken ct = default)
            => inner.GetLogsAsync(filter, ct);
        public Task<ulong> GetBlockNumberAsync(CancellationToken ct = default)
            => inner.GetBlockNumberAsync(ct);
        public Task<ulong> GetChainIdAsync(CancellationToken ct = default)
            => inner.GetChainIdAsync(ct);
        public Task<ulong> GetBlockTimestampAsync(ulong blockNumber, CancellationToken ct = default)
            => inner.GetBlockTimestampAsync(blockNumber, ct);
        public Task<ulong> GetTransactionCountAsync(string address, CancellationToken ct = default)
            => inner.GetTransactionCountAsync(address, ct);
        public Task<ulong> GetGasPriceAsync(CancellationToken ct = default)
            => inner.GetGasPriceAsync(ct);
        public Task<ulong> EstimateGasAsync(string from, string? to, string data, CancellationToken ct = default)
            => inner.EstimateGasAsync(from, to, data, ct);

        public async Task<string> SendRawTransactionAsync(byte[] signedTransaction, CancellationToken ct = default)
        {
            if (BeforeSendRawTransaction is not null)
                await BeforeSendRawTransaction();
            return await inner.SendRawTransactionAsync(signedTransaction, ct);
        }

        public Task<EthereumTransactionReceipt?> GetTransactionReceiptAsync(string transactionHash, CancellationToken ct = default)
        {
            BeforeReceipt?.Invoke();
            return SwallowReceipts
                ? Task.FromResult<EthereumTransactionReceipt?>(null)
                : inner.GetTransactionReceiptAsync(transactionHash, ct);
        }
    }
}
