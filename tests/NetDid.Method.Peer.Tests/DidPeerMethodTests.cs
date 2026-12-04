using AwesomeAssertions;
using NetCid;
using NetDid.Core;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Method.Peer;

namespace NetDid.Method.Peer.Tests;

public class DidPeerMethodTests
{
    private readonly DefaultKeyGenerator _keyGen = new();
    private readonly DefaultCryptoProvider _crypto = new();
    private readonly DidPeerMethod _method;

    public DidPeerMethodTests()
    {
        _method = new DidPeerMethod(_keyGen);
    }

    // --- Numalgo 0 ---

    [Fact]
    public async Task Numalgo0_CreateAndResolve_Ed25519()
    {
        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Zero,
            InceptionKeyType = KeyType.Ed25519
        });

        result.Did.Value.Should().StartWith("did:peer:0z");
        result.DidDocument.VerificationMethod.Should().HaveCount(2); // Ed25519 + X25519
        result.DidDocument.Authentication.Should().HaveCount(1);
        result.DidDocument.KeyAgreement.Should().HaveCount(1);

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument.Should().NotBeNull();
        resolved.ResolutionMetadata.Error.Should().BeNull();
        resolved.DidDocument!.Id.Value.Should().Be(result.Did.Value);
    }

    [Fact]
    public async Task Numalgo0_CreateAndResolve_P256()
    {
        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Zero,
            InceptionKeyType = KeyType.P256
        });

        result.Did.Value.Should().StartWith("did:peer:0z");
        result.DidDocument.VerificationMethod.Should().HaveCount(1);

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument.Should().NotBeNull();
        resolved.DidDocument!.VerificationMethod.Should().HaveCount(1);
    }

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public async Task Numalgo0_WithExistingKey(KeyType keyType)
    {
        using var signer = new KeyPairSigner(_keyGen.Generate(keyType), _crypto);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Zero,
            InceptionKeyType = keyType,
            ExistingKey = signer
        });

        result.Did.Value.Should().StartWith("did:peer:0z");

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.ResolutionMetadata.Error.Should().BeNull();
        resolved.DidDocument!.VerificationMethod![0].PublicKeyMultibase.Should().Be(signer.MultibasePublicKey);
    }

    [Fact]
    public async Task Numalgo0_WithValidUncompressedP256_NormalizesToSameDid()
    {
        using var key = _keyGen.Generate(KeyType.P256);
        using var signer = new KeyPairSigner(new KeyPair
        {
            KeyType = key.KeyType,
            PublicKey = key.KeyType.ToUncompressed(key.PublicKey),
            PrivateKey = new byte[32]
        }, _crypto);

        var created = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Zero,
            ExistingKey = signer
        });

        created.Did.Value.Should().Be($"did:peer:0{key.MultibasePublicKey}");
        var resolved = await _method.ResolveAsync(created.Did.Value);
        resolved.ResolutionMetadata.Error.Should().BeNull();
        resolved.DidDocument!.Id.Should().Be(created.Did);
    }

    [Theory]
    [InlineData(KeyType.Ed25519, 5, 0, 0)]
    [InlineData(KeyType.X25519, 5, 0, 0)]
    [InlineData(KeyType.P256, 33, 0x02, 0xff)]
    [InlineData(KeyType.P256, 65, 0x04, 0xff)]
    [InlineData(KeyType.P384, 49, 0x02, 0xff)]
    [InlineData(KeyType.P521, 67, 0x02, 0xff)]
    [InlineData(KeyType.Secp256k1, 33, 0x02, 0xff)]
    [InlineData(KeyType.Bls12381G1, 48, 0, 0)]
    [InlineData(KeyType.Bls12381G1, 48, 0xc0, 0)]
    [InlineData(KeyType.Bls12381G2, 95, 0xc0, 0)]
    [InlineData(KeyType.Bls12381G2, 96, 0xc0, 0)]
    [InlineData(KeyType.Bls12381G2, 96, 0x9f, 0xff)]
    public async Task Numalgo0_WithInvalidExistingPublicKey_Throws(
        KeyType keyType, int length, byte prefix, byte fill)
    {
        var publicKey = new byte[length];
        Array.Fill(publicKey, fill);
        publicKey[0] = prefix;

        await AssertNumalgo0RejectsExistingPublicKey(keyType, publicKey);
    }

    [Fact]
    public async Task Numalgo0_WithInvalidUncompressedP256Y_Throws()
    {
        using var validKey = _keyGen.Generate(KeyType.P256);
        var publicKey = new byte[65];
        publicKey[0] = 0x04;
        validKey.PublicKey.AsSpan(1).CopyTo(publicKey.AsSpan(1));
        publicKey.AsSpan(33).Fill(0xff);

        await AssertNumalgo0RejectsExistingPublicKey(KeyType.P256, publicKey);
    }

    private async Task AssertNumalgo0RejectsExistingPublicKey(KeyType keyType, byte[] publicKey)
    {
        using var signer = new KeyPairSigner(new KeyPair
        {
            KeyType = keyType,
            PublicKey = publicKey,
            PrivateKey = new byte[32]
        }, _crypto);

        var exception = await Assert.ThrowsAsync<ArgumentException>("options", () => _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Zero,
            ExistingKey = signer
        }));
        exception.Message.Should().Contain($"public key is invalid for {keyType}");
    }

    [Theory]
    [InlineData(KeyType.X25519, 5, 0, 0)]
    [InlineData(KeyType.P256, 33, 0x02, 0xff)]
    [InlineData(KeyType.Bls12381G1, 48, 0xc0, 0)]
    [InlineData(KeyType.Bls12381G2, 96, 0xc0, 0)]
    [InlineData(KeyType.Bls12381G2, 96, 0x9f, 0xff)]
    public async Task Resolve_EmbeddedInvalidPublicKey_ReturnsInvalidDid(
        KeyType keyType, int length, byte prefix, byte fill)
    {
        var publicKey = new byte[length];
        Array.Fill(publicKey, fill);
        publicKey[0] = prefix;
        var multibase = Multibase.Encode(Multicodec.Prefix(keyType.GetMulticodec(), publicKey),
            MultibaseEncoding.Base58Btc);

        foreach (var did in new[] { $"did:peer:0{multibase}", $"did:peer:2.A{multibase}" })
        {
            var result = await _method.ResolveAsync(did);

            result.DidDocument.Should().BeNull();
            result.ResolutionMetadata.Error.Should().Be("invalidDid", "{0} embeds an invalid public key", did);
        }
    }

    // --- Numalgo 2 ---

    [Fact]
    public async Task Numalgo2_CreateAndResolve_WithKeysAndService()
    {
        var authKey = _keyGen.Generate(KeyType.Ed25519);
        var agreeKey = _keyGen.Generate(KeyType.X25519);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(authKey, _crypto), PeerPurpose.Authentication),
                new PeerKeyPurpose(new KeyPairSigner(agreeKey, _crypto), PeerPurpose.KeyAgreement)
            ],
            Services =
            [
                new Service
                {
                    Id = "#didcomm",
                    Type = "DIDCommMessaging",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/didcomm")
                }
            ]
        });

        result.Did.Value.Should().StartWith("did:peer:2.");
        result.Did.Value.Should().Contain(".V"); // Authentication prefix
        result.Did.Value.Should().Contain(".E"); // KeyAgreement prefix (was 'A', now 'E')
        result.DidDocument.VerificationMethod.Should().HaveCount(2);
        result.DidDocument.Authentication.Should().HaveCount(1);
        result.DidDocument.KeyAgreement.Should().HaveCount(1);
        result.DidDocument.Service.Should().HaveCount(1);

        // Resolve
        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument.Should().NotBeNull();
        resolved.DidDocument!.VerificationMethod.Should().HaveCount(2);
        resolved.DidDocument.Authentication.Should().HaveCount(1);
        resolved.DidDocument.KeyAgreement.Should().HaveCount(1);
        resolved.DidDocument.Service.Should().HaveCount(1);
        resolved.DidDocument.Service![0].Type.Should().Be("DIDCommMessaging");
    }

    [Fact]
    public async Task Numalgo2_ServiceEndpointPreserved()
    {
        var authKey = _keyGen.Generate(KeyType.Ed25519);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(authKey, _crypto), PeerPurpose.Authentication)
            ],
            Services =
            [
                new Service
                {
                    Id = "#svc",
                    Type = "DIDCommMessaging",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://relay.example.com/endpoint")
                }
            ]
        });

        var resolved = await _method.ResolveAsync(result.Did.Value);
        var svc = resolved.DidDocument!.Service![0];
        svc.ServiceEndpoint.IsUri.Should().BeTrue();
        svc.ServiceEndpoint.Uri.Should().Be("https://relay.example.com/endpoint");
    }

    [Fact]
    public async Task Numalgo2_MultipleKeys()
    {
        var authKey1 = _keyGen.Generate(KeyType.Ed25519);
        var authKey2 = _keyGen.Generate(KeyType.P256);
        var agreeKey = _keyGen.Generate(KeyType.X25519);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(authKey1, _crypto), PeerPurpose.Authentication),
                new PeerKeyPurpose(new KeyPairSigner(authKey2, _crypto), PeerPurpose.Authentication),
                new PeerKeyPurpose(new KeyPairSigner(agreeKey, _crypto), PeerPurpose.KeyAgreement)
            ]
        });

        result.DidDocument.VerificationMethod.Should().HaveCount(3);
        result.DidDocument.Authentication.Should().HaveCount(2);
        result.DidDocument.KeyAgreement.Should().HaveCount(1);

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument!.VerificationMethod.Should().HaveCount(3);
    }

    [Fact]
    public async Task Numalgo2_NoKeys_Throws()
    {
        var act = () => _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys = []
        });

        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task Numalgo2_AssertionMethod_RoundTrip()
    {
        var assertKey = _keyGen.Generate(KeyType.Ed25519);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(assertKey, _crypto), PeerPurpose.Assertion)
            ]
        });

        result.Did.Value.Should().Contain(".A"); // Assertion prefix
        result.DidDocument.AssertionMethod.Should().HaveCount(1);
        result.DidDocument.Authentication.Should().BeNull();
        result.DidDocument.KeyAgreement.Should().BeNull();

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument!.AssertionMethod.Should().HaveCount(1);
        resolved.DidDocument.Authentication.Should().BeNull();
    }

    [Fact]
    public async Task Numalgo2_CapabilityInvocationAndDelegation_RoundTrip()
    {
        var invokeKey = _keyGen.Generate(KeyType.Ed25519);
        var delegateKey = _keyGen.Generate(KeyType.P256);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(invokeKey, _crypto), PeerPurpose.CapabilityInvocation),
                new PeerKeyPurpose(new KeyPairSigner(delegateKey, _crypto), PeerPurpose.CapabilityDelegation)
            ]
        });

        result.Did.Value.Should().Contain(".I"); // CapabilityInvocation prefix
        result.Did.Value.Should().Contain(".D"); // CapabilityDelegation prefix
        result.DidDocument.CapabilityInvocation.Should().HaveCount(1);
        result.DidDocument.CapabilityDelegation.Should().HaveCount(1);
        result.DidDocument.Authentication.Should().BeNull();

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument!.CapabilityInvocation.Should().HaveCount(1);
        resolved.DidDocument.CapabilityDelegation.Should().HaveCount(1);
    }

    [Fact]
    public async Task Numalgo2_AllPurposeCodes_RoundTrip()
    {
        var assertKey = _keyGen.Generate(KeyType.Ed25519);
        var agreeKey = _keyGen.Generate(KeyType.X25519);
        var authKey = _keyGen.Generate(KeyType.Ed25519);
        var invokeKey = _keyGen.Generate(KeyType.P256);
        var delegateKey = _keyGen.Generate(KeyType.P256);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(assertKey, _crypto), PeerPurpose.Assertion),
                new PeerKeyPurpose(new KeyPairSigner(agreeKey, _crypto), PeerPurpose.KeyAgreement),
                new PeerKeyPurpose(new KeyPairSigner(authKey, _crypto), PeerPurpose.Authentication),
                new PeerKeyPurpose(new KeyPairSigner(invokeKey, _crypto), PeerPurpose.CapabilityInvocation),
                new PeerKeyPurpose(new KeyPairSigner(delegateKey, _crypto), PeerPurpose.CapabilityDelegation)
            ],
            Services =
            [
                new Service
                {
                    Id = "#svc",
                    Type = "DIDCommMessaging",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/endpoint")
                }
            ]
        });

        result.Did.Value.Should().StartWith("did:peer:2.");
        result.DidDocument.VerificationMethod.Should().HaveCount(5);
        result.DidDocument.AssertionMethod.Should().HaveCount(1);
        result.DidDocument.KeyAgreement.Should().HaveCount(1);
        result.DidDocument.Authentication.Should().HaveCount(1);
        result.DidDocument.CapabilityInvocation.Should().HaveCount(1);
        result.DidDocument.CapabilityDelegation.Should().HaveCount(1);
        result.DidDocument.Service.Should().HaveCount(1);

        // Resolve and verify all relationships survive
        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument.Should().NotBeNull();
        resolved.DidDocument!.VerificationMethod.Should().HaveCount(5);
        resolved.DidDocument.AssertionMethod.Should().HaveCount(1);
        resolved.DidDocument.KeyAgreement.Should().HaveCount(1);
        resolved.DidDocument.Authentication.Should().HaveCount(1);
        resolved.DidDocument.CapabilityInvocation.Should().HaveCount(1);
        resolved.DidDocument.CapabilityDelegation.Should().HaveCount(1);
        resolved.DidDocument.Service.Should().HaveCount(1);
    }

    [Fact]
    public async Task Numalgo2_VmIds_Are1Based_AndRelative()
    {
        var key1 = _keyGen.Generate(KeyType.Ed25519);
        var key2 = _keyGen.Generate(KeyType.X25519);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(key1, _crypto), PeerPurpose.Authentication),
                new PeerKeyPurpose(new KeyPairSigner(key2, _crypto), PeerPurpose.KeyAgreement)
            ]
        });

        var did = result.Did.Value;

        // Create path: IDs should be relative and 1-based per DIF peer-DID spec
        result.DidDocument.VerificationMethod![0].Id.Should().Be("#key-1");
        result.DidDocument.VerificationMethod[1].Id.Should().Be("#key-2");

        // Resolve path: same
        var resolved = await _method.ResolveAsync(did);
        resolved.DidDocument!.VerificationMethod![0].Id.Should().Be("#key-1");
        resolved.DidDocument.VerificationMethod[1].Id.Should().Be("#key-2");
    }

    [Fact]
    public async Task Numalgo2_CallerServiceId_PreservedThroughRoundTrip()
    {
        var key = _keyGen.Generate(KeyType.Ed25519);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(key, _crypto), PeerPurpose.Authentication)
            ],
            Services =
            [
                new Service
                {
                    Id = "#my-custom-svc",
                    Type = "DIDCommMessaging",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/endpoint")
                }
            ]
        });

        var did = result.Did.Value;

        // Create path: caller-provided ID preserved as relative fragment
        result.DidDocument.Service![0].Id.Should().Be("#my-custom-svc");

        // Resolve path: same
        var resolved = await _method.ResolveAsync(did);
        resolved.DidDocument!.Service![0].Id.Should().Be("#my-custom-svc");
    }

    [Fact]
    public async Task Numalgo2_AutoGeneratedServiceIds_FollowSpecConvention()
    {
        var key = _keyGen.Generate(KeyType.Ed25519);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(key, _crypto), PeerPurpose.Authentication)
            ],
            Services =
            [
                new Service
                {
                    Id = "", // no id: auto-generated
                    Type = "DIDCommMessaging",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://a.example.com")
                },
                new Service
                {
                    Id = "",
                    Type = "LinkedDomains",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://b.example.com")
                }
            ]
        });

        // Per spec: first auto = "#service", second auto = "#service-1" (relative fragments)
        result.DidDocument.Service![0].Id.Should().Be("#service");
        result.DidDocument.Service[1].Id.Should().Be("#service-1");
    }

    // The DIF spec: "service id attributes MUST be relative", and an id is generated only "If the
    // id is NOT set". A relative id without a leading '#' used to be dropped silently and
    // replaced by "#service" (PR #149 review round 2).
    [Fact]
    public async Task Numalgo2_ExplicitRelativeServiceIds_ArePreserved()
    {
        var key = _keyGen.Generate(KeyType.Ed25519);

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys = [new PeerKeyPurpose(new KeyPairSigner(key, _crypto), PeerPurpose.Authentication)],
            Services =
            [
                new Service
                {
                    Id = "not-a-fragment",
                    Type = "DIDCommMessaging",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://a.example.com")
                },
                new Service
                {
                    Id = "/svc/b",
                    Type = "LinkedDomains",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://b.example.com")
                }
            ]
        });
        var resolved = await _method.ResolveAsync(result.Did.Value);

        result.DidDocument.Service!.Select(s => s.Id).Should().Equal("not-a-fragment", "/svc/b");
        resolved.DidDocument!.Service!.Select(s => s.Id).Should().Equal("not-a-fragment", "/svc/b");
    }

    // --- Numalgo 4 ---

    [Fact]
    public async Task Numalgo4_CreateAndResolveLongForm()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ],
            Authentication =
            [
                VerificationRelationshipEntry.FromReference("#key-0")
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        result.Did.Value.Should().StartWith("did:peer:4z");
        result.Did.Value.Should().Contain(":"); // Long form has ':'
        result.DidDocument.VerificationMethod.Should().HaveCount(1);

        // Resolve the long-form DID
        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument.Should().NotBeNull();
        resolved.DidDocument!.Id.Value.Should().Be(result.Did.Value);
        resolved.DidDocument.VerificationMethod.Should().HaveCount(1);
        resolved.DidDocument.Authentication.Should().HaveCount(1);
    }

    [Fact]
    public async Task Numalgo4_ShortFormOnly_ReturnsNotFound()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        // Extract short form only (everything before the ':')
        var fullDid = result.Did.Value;
        var parts = fullDid.Split(':');
        // did:peer:4{hash}:{longform} -> did:peer:4{hash}
        var shortFormDid = $"{parts[0]}:{parts[1]}:{parts[2]}";

        var resolved = await _method.ResolveAsync(shortFormDid);
        resolved.DidDocument.Should().BeNull();
        resolved.ResolutionMetadata.Error.Should().Be("notFound");
    }

    [Fact]
    public async Task Numalgo4_ControllerRewritten()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        // Per spec: input document MUST NOT include id. Controller and VM controller
        // are omitted — they will be set to the DID during contextualization.
        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ],
            Authentication =
            [
                VerificationRelationshipEntry.FromReference("#key-0")
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        // VM controller should be set to the actual DID during contextualization
        result.DidDocument.VerificationMethod![0].Controller.Value.Should().Be(result.Did.Value);

        // Resolve round-trip
        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument!.VerificationMethod![0].Controller.Value.Should().Be(result.Did.Value);
    }

    [Fact]
    public async Task Numalgo4_EmbeddedVerificationMethod_Rewritten()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            Authentication =
            [
                VerificationRelationshipEntry.FromEmbedded(new VerificationMethod
                {
                    Id = "#embedded-key",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                })
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        var embeddedVm = result.DidDocument.Authentication![0].EmbeddedMethod!;
        embeddedVm.Id.Should().Be(result.Did.Value + "#embedded-key");
        embeddedVm.Controller.Value.Should().Be(result.Did.Value);

        // Resolve round-trip
        var resolved = await _method.ResolveAsync(result.Did.Value);
        var resolvedVm = resolved.DidDocument!.Authentication![0].EmbeddedMethod!;
        resolvedVm.Id.Should().Be(result.Did.Value + "#embedded-key");
        resolvedVm.Controller.Value.Should().Be(result.Did.Value);
    }

    [Fact]
    public async Task Numalgo4_ContextPreserved()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            Context = ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        result.DidDocument.Context.Should().HaveCount(2);

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument!.Context.Should().HaveCount(2);
    }

    [Fact]
    public async Task Numalgo4_AdditionalPropertiesPreserved()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);
        var customElement = System.Text.Json.JsonDocument.Parse("\"custom-value\"").RootElement.Clone();

        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ],
            AdditionalProperties = new Dictionary<string, System.Text.Json.JsonElement>
            {
                ["customProp"] = customElement
            }
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        result.DidDocument.AdditionalProperties.Should().ContainKey("customProp");

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument!.AdditionalProperties.Should().ContainKey("customProp");
        resolved.DidDocument.AdditionalProperties!["customProp"].GetString().Should().Be("custom-value");
    }

    [Fact]
    public async Task Numalgo4_ServiceIdRewritten()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ],
            Service =
            [
                new Service
                {
                    Id = "#svc-0",
                    Type = "DIDCommMessaging",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/endpoint")
                }
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        result.DidDocument.Service.Should().HaveCount(1);
        result.DidDocument.Service![0].Id.Should().Be(result.Did.Value + "#svc-0");

        var resolved = await _method.ResolveAsync(result.Did.Value);
        resolved.DidDocument!.Service.Should().HaveCount(1);
        resolved.DidDocument.Service![0].Id.Should().Be(result.Did.Value + "#svc-0");
        resolved.DidDocument.Service[0].ServiceEndpoint.Uri.Should().Be("https://example.com/endpoint");
    }

    [Fact]
    public async Task Numalgo4_TamperedLongForm_ReturnsNotFound()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        // Tamper with the long-form portion
        var tampered = result.Did.Value + "TAMPERED";
        var resolved = await _method.ResolveAsync(tampered);
        resolved.DidDocument.Should().BeNull();
    }

    [Fact]
    public async Task Numalgo4_LongFormUsesMultibaseMulticodecEncoding()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        // Long-form should use multibase base58btc (starts with 'z'), not base64url
        var fullDid = result.Did.Value;
        var lastColon = fullDid.LastIndexOf(':');
        var longFormPart = fullDid[(lastColon + 1)..];
        longFormPart.Should().StartWith("z", "long-form should be multibase base58btc encoded");

        // Short-form hash should also be multibase base58btc
        var shortFormPart = fullDid["did:peer:4".Length..lastColon];
        shortFormPart.Should().StartWith("z", "short-form hash should be multibase base58btc encoded");
    }

    [Fact]
    public async Task Numalgo4_AlsoKnownAs_ContainsShortFormDid()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        var fullDid = result.Did.Value;
        var lastColon = fullDid.LastIndexOf(':');
        var shortFormDid = fullDid[..lastColon];

        // Create path: alsoKnownAs should include short-form DID
        result.DidDocument.AlsoKnownAs.Should().NotBeNull();
        result.DidDocument.AlsoKnownAs.Should().Contain(shortFormDid);

        // Resolve path: same
        var resolved = await _method.ResolveAsync(fullDid);
        resolved.DidDocument!.AlsoKnownAs.Should().NotBeNull();
        resolved.DidDocument.AlsoKnownAs.Should().Contain(shortFormDid);
    }

    [Fact]
    public async Task Numalgo4_AlsoKnownAs_PreservesExistingEntries()
    {
        var keyPair = _keyGen.Generate(KeyType.Ed25519);

        var inputDoc = new DidDocument
        {
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#key-0",
                    Type = "Multikey",
                    PublicKeyMultibase = keyPair.MultibasePublicKey
                }
            ],
            AlsoKnownAs = ["https://example.com/user/alice"]
        };

        var result = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = inputDoc
        });

        // Should have both the original entry and the short-form DID
        result.DidDocument.AlsoKnownAs.Should().HaveCount(2);
        result.DidDocument.AlsoKnownAs.Should().Contain("https://example.com/user/alice");

        var fullDid = result.Did.Value;
        var lastColon = fullDid.LastIndexOf(':');
        var shortFormDid = fullDid[..lastColon];
        result.DidDocument.AlsoKnownAs.Should().Contain(shortFormDid);
    }

    // --- Resolution edge cases ---

    [Fact]
    public async Task Resolve_WrongMethod_ReturnsMethodNotSupported()
    {
        var result = await _method.ResolveAsync("did:key:z6Mktest");
        result.ResolutionMetadata.Error.Should().Be("methodNotSupported");
    }

    [Fact]
    public async Task Resolve_UnknownNumalgo_ReturnsNotFound()
    {
        var result = await _method.ResolveAsync("did:peer:9invalidnumalgo");
        result.DidDocument.Should().BeNull();
        result.ResolutionMetadata.Error.Should().Be("notFound");
    }

    // --- Capabilities ---

    [Fact]
    public void Capabilities_CreateAndResolve()
    {
        _method.Capabilities.Should().HaveFlag(DidMethodCapabilities.Create);
        _method.Capabilities.Should().HaveFlag(DidMethodCapabilities.Resolve);
        _method.Capabilities.Should().NotHaveFlag(DidMethodCapabilities.Update);
        _method.Capabilities.Should().NotHaveFlag(DidMethodCapabilities.Deactivate);
    }

    [Fact]
    public void MethodName_IsPeer()
    {
        _method.MethodName.Should().Be("peer");
    }

    // --- Discovery surface (issue #36) ---

    [Fact]
    public void SupportedKeyTypes_ContainsAllKeyTypeEnumValues()
    {
        // did:peer numalgo 0/2 use the same multicodec encoding as did:key, and numalgo 4
        // can carry arbitrary verification methods, so every KeyType is accepted.
        var expected = Enum.GetValues<KeyType>();
        _method.SupportedKeyTypes.Should().BeEquivalentTo(expected);
    }

    [Fact]
    public void SupportedKeyTypes_ReturnsSameInstanceAcrossCalls()
    {
        _method.SupportedKeyTypes.Should().BeSameAs(_method.SupportedKeyTypes);
    }

    [Fact]
    public void SupportsRecovery_IsFalse_UntilRecoveryApiLands()
    {
        _method.SupportsRecovery.Should().BeFalse();
        _method.RecoveryMaterialSpec.Should().BeNull();
    }

    // --- Issue #52: numalgo 2 key-segment validation ---

    private static string EncodeMultikey(ulong codec, byte[] payload)
        => Multibase.Encode(Multicodec.Prefix(codec, payload), MultibaseEncoding.Base58Btc);

    [Fact]
    public async Task Issue52_Numalgo2_InvalidMultibasePrefix_ReturnsInvalidDid()
    {
        // "not-a-real-multibase-key" — first char 'n' is not a known multibase prefix.
        var result = await _method.ResolveAsync("did:peer:2.Vnot-a-real-multibase-key");

        result.DidDocument.Should().BeNull();
        result.ResolutionMetadata.Error.Should().Be("invalidDid");
    }

    [Fact]
    public async Task Issue52_Numalgo2_UnknownMulticodec_ReturnsInvalidDid()
    {
        // Codec 0x55 ("raw") is not a registered key codec — ToKeyType throws.
        var multikey = EncodeMultikey(0x55, new byte[32]);

        var result = await _method.ResolveAsync($"did:peer:2.V{multikey}");

        result.DidDocument.Should().BeNull();
        result.ResolutionMetadata.Error.Should().Be("invalidDid");
    }

    [Fact]
    public async Task Issue52_Numalgo2_Ed25519WrongLength_ReturnsInvalidDid()
    {
        // Ed25519 codec + 1-byte payload (expected: 32).
        var multikey = EncodeMultikey(Multicodec.Ed25519Pub, new byte[] { 0x42 });

        var result = await _method.ResolveAsync($"did:peer:2.V{multikey}");

        result.DidDocument.Should().BeNull();
        result.ResolutionMetadata.Error.Should().Be("invalidDid");
    }

    [Fact]
    public async Task Issue52_Numalgo2_P256InvalidPoint_ReturnsInvalidDid()
    {
        // P-256 codec + 33 bytes of 0xFF: well-formed compressed point header
        // (0xFF doesn't even look like 0x02/0x03), but the X coordinate is not on the curve.
        var garbage = new byte[33];
        Array.Fill<byte>(garbage, 0xFF);
        var multikey = EncodeMultikey(Multicodec.P256Pub, garbage);

        var result = await _method.ResolveAsync($"did:peer:2.V{multikey}");

        result.DidDocument.Should().BeNull();
        result.ResolutionMetadata.Error.Should().Be("invalidDid");
    }

    [Fact]
    public async Task Issue52_Numalgo2_MalformedKeyAmongValidSegments_StillFails()
    {
        // Build a legitimate did:peer:2 with one good Ed25519 key, then append a bad V segment.
        var goodKey = _keyGen.Generate(KeyType.Ed25519);
        var goodSigner = new KeyPairSigner(goodKey, _crypto);
        var good = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys = [new PeerKeyPurpose(goodSigner, PeerPurpose.Authentication)]
        });

        var tampered = good.Did.Value + ".Vnot-a-real-multibase-key";
        var result = await _method.ResolveAsync(tampered);

        result.DidDocument.Should().BeNull();
        result.ResolutionMetadata.Error.Should().Be("invalidDid");
    }

    [Fact]
    public async Task Issue52_Numalgo2_ValidEd25519AndP256_StillResolves()
    {
        // Spot-check the legitimate path: a multi-key numalgo 2 with Ed25519 + P-256
        // continues to resolve after the validation change.
        var edKey = _keyGen.Generate(KeyType.Ed25519);
        var p256Key = _keyGen.Generate(KeyType.P256);

        var created = await _method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys =
            [
                new PeerKeyPurpose(new KeyPairSigner(edKey, _crypto), PeerPurpose.Authentication),
                new PeerKeyPurpose(new KeyPairSigner(p256Key, _crypto), PeerPurpose.Assertion)
            ]
        });

        var resolved = await _method.ResolveAsync(created.Did.Value);

        resolved.DidDocument.Should().NotBeNull();
        resolved.ResolutionMetadata.Error.Should().BeNull();
        resolved.DidDocument!.VerificationMethod.Should().HaveCount(2);
    }

    // --- Issue #97: dispose generated KeyPair (ND-E8 follow-up) ---

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.X25519)]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public async Task Issue97_Numalgo0_FreshKey_DisposesGeneratedKeyPair(KeyType keyType)
    {
        var recordingGen = new RecordingKeyGenerator();
        var method = new DidPeerMethod(recordingGen);

        var result = await method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Zero,
            InceptionKeyType = keyType
        });

        // NetCrypto 1.2.0 KeyPair.Dispose() zeroizes key material; access afterwards throws.
        recordingGen.GeneratedPairs.Should().HaveCount(1);
        var pair = recordingGen.GeneratedPairs[0];
        var accessAfterCreate = () => pair.PublicKey;
        accessAfterCreate.Should().Throw<ObjectDisposedException>(
            because: "Numalgo0 Create must dispose the KeyPair it generates and discards");

        // The DID must still encode the public key read before disposal. The snapshot must be
        // real pre-disposal bytes, not a zeroized alias, or this comparison proves nothing.
        recordingGen.GeneratedPublicKeys[0].Should().Contain(b => b != 0);
        var expectedMultibase = EncodeMultikey(keyType.GetMulticodec(), recordingGen.GeneratedPublicKeys[0]);
        result.Did.Value.Should().Be($"did:peer:0{expectedMultibase}");
    }

    /// <summary>
    /// Test helper: delegates to DefaultKeyGenerator but records every generated KeyPair
    /// (and a pre-disposal copy of its public key) so tests can observe disposal.
    /// A hand-rolled fake because NSubstitute cannot intercept ReadOnlySpan parameters.
    /// </summary>
    private sealed class RecordingKeyGenerator : IKeyGenerator
    {
        private readonly DefaultKeyGenerator _inner = new();

        public List<KeyPair> GeneratedPairs { get; } = [];
        public List<byte[]> GeneratedPublicKeys { get; } = [];

        public KeyPair Generate(KeyType keyType)
        {
            var pair = _inner.Generate(keyType);
            GeneratedPairs.Add(pair);
            // Clone so the snapshot stays valid even if PublicKey's defensive copy ever regressed
            // to returning the (later zeroized) backing store.
            GeneratedPublicKeys.Add((byte[])pair.PublicKey.Clone());
            return pair;
        }

        public KeyPair FromPrivateKey(KeyType keyType, ReadOnlySpan<byte> privateKey)
            => _inner.FromPrivateKey(keyType, privateKey);

        public PublicKeyReference FromPublicKey(KeyType keyType, ReadOnlySpan<byte> publicKey)
            => _inner.FromPublicKey(keyType, publicKey);

        public KeyPair DeriveX25519FromEd25519(KeyPair ed25519KeyPair)
            => _inner.DeriveX25519FromEd25519(ed25519KeyPair);

        public PublicKeyReference DeriveX25519PublicKeyFromEd25519(ReadOnlySpan<byte> ed25519PublicKey)
            => _inner.DeriveX25519PublicKeyFromEd25519(ed25519PublicKey);
    }
}
