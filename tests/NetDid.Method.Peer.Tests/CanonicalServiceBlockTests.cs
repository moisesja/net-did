using System.Text;
using AwesomeAssertions;
using NetCid;
using NetCrypto;
using NetDid.Method.Peer;

namespace NetDid.Method.Peer.Tests;

/// <summary>
/// A did:peer:2 service block is base64url without padding. <c>Convert.FromBase64String</c> ignores
/// the unused low bits of the last character, so flipping one gave a second DID string for the same
/// document (round-6 review, the service-block counterpart of the base58-btc rule for keys). Only the
/// canonical encoding resolves now.
/// </summary>
public class CanonicalServiceBlockTests
{
    private const string Base64UrlAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    [Fact]
    public async Task ServiceBlockWithNonZeroPadBits_IsInvalidDid()
    {
        var generator = new DefaultKeyGenerator();
        using var key = generator.Generate(KeyType.Ed25519);
        var method = new DidPeerMethod(generator);
        var multikey = Multibase.Encode(Multicodec.Prefix(KeyType.Ed25519.GetMulticodec(), key.PublicKey), MultibaseEncoding.Base58Btc);
        // A block whose length leaves unused bits in its last character (length % 4 of 2 or 3).
        var block = "";
        for (var n = 1; block.Length % 4 is 0 or 1; n++)
            block = Convert.ToBase64String(Encoding.UTF8.GetBytes(
                    "{\"t\":\"dm\",\"s\":{\"uri\":\"https://example.com/" + new string('a', n) + "\"}}"))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var aliasBlock = block[..^1] + Base64UrlAlphabet[Base64UrlAlphabet.IndexOf(block[^1]) ^ 1];

        var canonical = await method.ResolveAsync($"did:peer:2.V{multikey}.S{block}");
        var alias = await method.ResolveAsync($"did:peer:2.V{multikey}.S{aliasBlock}");

        canonical.ResolutionMetadata.Error.Should().BeNull();
        alias.ResolutionMetadata.Error.Should().Be("invalidDid");
    }
}
