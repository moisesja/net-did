using System.Security.Cryptography;
using System.Text;
using AwesomeAssertions;
using NetCid;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Method.Peer;

namespace NetDid.Method.Peer.Tests;

/// <summary>
/// The peer DID ABNF fixes <c>transform = "z"</c> (base58-btc) for numalgo 0 and 2 keys, and
/// numalgo 4's long form is base58-btc like its short form. Resolution used to decode any multibase
/// base, so one key or document had several valid DID strings; code that compares DID strings
/// (deny lists, caches) could be bypassed with an alias. Other bases are now <c>invalidDid</c>.
/// </summary>
public class MultibaseHeaderTests
{
    private readonly DefaultKeyGenerator _keyGen = new();

    public static TheoryData<MultibaseEncoding> OtherBases =>
    [
        MultibaseEncoding.Base64Url,
        MultibaseEncoding.Base32Lower,
        MultibaseEncoding.Base32Upper,
        MultibaseEncoding.Base36Lower,
        MultibaseEncoding.Base36Upper,
    ];

    private static string Multikey(KeyPair key, MultibaseEncoding encoding)
        => Multibase.Encode(Multicodec.Prefix(key.KeyType.GetMulticodec(), key.PublicKey), encoding);

    [Theory]
    [MemberData(nameof(OtherBases))]
    public async Task Numalgo0And2_KeyInAnotherBase_IsInvalidDid(MultibaseEncoding encoding)
    {
        using var key = _keyGen.Generate(KeyType.Ed25519);
        var method = new DidPeerMethod(_keyGen);

        var canonical0 = await method.ResolveAsync($"did:peer:0{Multikey(key, MultibaseEncoding.Base58Btc)}");
        var canonical2 = await method.ResolveAsync($"did:peer:2.V{Multikey(key, MultibaseEncoding.Base58Btc)}");
        var alias0 = await method.ResolveAsync($"did:peer:0{Multikey(key, encoding)}");
        var alias2 = await method.ResolveAsync($"did:peer:2.V{Multikey(key, encoding)}");

        canonical0.ResolutionMetadata.Error.Should().BeNull();
        canonical2.ResolutionMetadata.Error.Should().BeNull();
        alias0.ResolutionMetadata.Error.Should().Be("invalidDid");
        alias2.ResolutionMetadata.Error.Should().Be("invalidDid");
    }

    [Fact]
    public async Task Numalgo4_LongFormInAnotherBase_IsInvalidDid()
    {
        using var key = _keyGen.Generate(KeyType.Ed25519);
        var method = new DidPeerMethod(_keyGen);
        var created = await method.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Four,
            InputDocument = new DidDocument
            {
                VerificationMethod =
                [
                    new VerificationMethod { Id = "#key-0", Type = "Multikey", PublicKeyMultibase = key.MultibasePublicKey }
                ],
                Authentication = [VerificationRelationshipEntry.FromReference("#key-0")]
            }
        });
        var longForm = created.Did.Value[(created.Did.Value.LastIndexOf(':') + 1)..];
        // The same document in base64url, with a short form that matches the new long form.
        var aliasLongForm = Multibase.Encode(Multibase.Decode(longForm), MultibaseEncoding.Base64Url);
        var aliasShortForm = Multibase.Encode(
            Multihash.Encode(0x12, SHA256.HashData(Encoding.UTF8.GetBytes(aliasLongForm))), MultibaseEncoding.Base58Btc);

        var canonical = await method.ResolveAsync(created.Did.Value);
        var alias = await method.ResolveAsync($"did:peer:4{aliasShortForm}:{aliasLongForm}");

        canonical.ResolutionMetadata.Error.Should().BeNull();
        alias.ResolutionMetadata.Error.Should().Be("invalidDid");
    }

    /// <summary>A signer that advertises its key in another base: numalgo 2 Create refuses it.</summary>
    [Fact]
    public async Task Numalgo2Create_SignerKeyInAnotherBase_IsRefused()
    {
        using var key = _keyGen.Generate(KeyType.Ed25519);
        var signer = new AdvertisedKeySigner(key.KeyType, Multikey(key, MultibaseEncoding.Base64Url));

        var act = () => new DidPeerMethod(_keyGen).CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys = [new PeerKeyPurpose(signer, PeerPurpose.Authentication)]
        });

        await act.Should().ThrowAsync<ArgumentException>();
    }

    private sealed class AdvertisedKeySigner(KeyType keyType, string multibase) : ISigner
    {
        public KeyType KeyType => keyType;
        public ReadOnlyMemory<byte> PublicKey => Array.Empty<byte>();
        public string MultibasePublicKey => multibase;
        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
            => throw new NotSupportedException("Numalgo 2 Create does not sign.");
    }
}
