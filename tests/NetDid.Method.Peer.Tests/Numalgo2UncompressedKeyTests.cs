using AwesomeAssertions;
using NetCid;
using NetCrypto;
using NetDid.Method.Peer;

namespace NetDid.Method.Peer.Tests;

/// <summary>
/// did:peer:2 Create embeds EC keys as compressed SEC1, as numalgo 0 already did. A signer can
/// advertise a valid uncompressed point: a third-party key store's <c>KeyInstanceSigner</c> keeps
/// the form the store reports. Numalgo 2 used to embed it as given, which its own resolution
/// refused (<see cref="ArgumentException"/>), so the same key worked for numalgo 0 and not for
/// numalgo 2.
/// </summary>
public class Numalgo2UncompressedKeyTests
{
    /// <summary>Advertises the uncompressed form of a key; numalgo 2 Create never signs.</summary>
    private sealed class UncompressedSigner(KeyType keyType, byte[] uncompressed) : ISigner
    {
        public KeyType KeyType => keyType;
        public ReadOnlyMemory<byte> PublicKey => uncompressed;
        public string MultibasePublicKey => Multibase.Encode(
            Multicodec.Prefix(keyType.GetMulticodec(), uncompressed), MultibaseEncoding.Base58Btc);

        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
            => throw new NotSupportedException("Numalgo 2 Create does not sign.");
    }

    private static DidPeerCreateOptions Options(ISigner key)
        => new() { Numalgo = PeerNumalgo.Two, Keys = [new PeerKeyPurpose(key, PeerPurpose.Authentication)] };

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    public async Task UncompressedEcKey_IsEmbeddedCompressed_AndResolves(KeyType keyType)
    {
        var generator = new DefaultKeyGenerator();
        using var pair = generator.Generate(keyType);
        var method = new DidPeerMethod(generator);
        var expected = await method.CreateAsync(Options(new KeyPairSigner(pair, new DefaultCryptoProvider())));

        var created = await method.CreateAsync(Options(
            new UncompressedSigner(keyType, keyType.ToUncompressed(pair.PublicKey))));
        var resolved = await method.ResolveAsync(created.Did.Value);

        created.Did.Value.Should().Be(expected.Did.Value, "the compressed and uncompressed forms are one key");
        resolved.ResolutionMetadata.Error.Should().BeNull();
    }

    [Fact]
    public async Task UncompressedKeyOffTheCurve_IsStillRefused()
    {
        var generator = new DefaultKeyGenerator();
        using var pair = generator.Generate(KeyType.P256);
        var offCurve = KeyType.P256.ToUncompressed(pair.PublicKey);
        offCurve[^1] ^= 0x01;

        var act = () => new DidPeerMethod(generator).CreateAsync(Options(new UncompressedSigner(KeyType.P256, offCurve)));

        await act.Should().ThrowAsync<ArgumentException>();
    }

    /// <summary>
    /// Only base58btc input is rewritten. An uncompressed key in another multibase encoding is
    /// refused exactly as before, so compression never gives one key a DID in a second encoding.
    /// </summary>
    [Fact]
    public async Task UncompressedKeyInAnotherMultibaseEncoding_IsNotRewritten()
    {
        var generator = new DefaultKeyGenerator();
        using var pair = generator.Generate(KeyType.P256);
        var uncompressed = KeyType.P256.ToUncompressed(pair.PublicKey);
        var signer = new AdvertisedMultibaseSigner(KeyType.P256, Multibase.Encode(
            Multicodec.Prefix(KeyType.P256.GetMulticodec(), uncompressed), MultibaseEncoding.Base64Url));

        var act = () => new DidPeerMethod(generator).CreateAsync(Options(signer));

        await act.Should().ThrowAsync<ArgumentException>();
    }

    private sealed class AdvertisedMultibaseSigner(KeyType keyType, string multibase) : ISigner
    {
        public KeyType KeyType => keyType;
        public ReadOnlyMemory<byte> PublicKey => Array.Empty<byte>();
        public string MultibasePublicKey => multibase;
        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
            => throw new NotSupportedException("Numalgo 2 Create does not sign.");
    }
}
