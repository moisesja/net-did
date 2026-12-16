using System.Text;
using AwesomeAssertions;
using NetCid;
using NetCrypto;
using NetDid.Method.Peer;

namespace NetDid.Method.Peer.Tests;

/// <summary>
/// The peer DID ABNF is <c>"did:peer:2" 1*element</c> with <c>element = "." ( key / service )</c>.
/// Resolution ignored the character after <c>2</c> and skipped empty elements, so one document had
/// many DID strings (<c>did:peer:2..V…</c>, <c>did:peer:2xV…</c>, a trailing <c>.</c>), the deny-list
/// bypass the base58-btc and service-block rules close (round-7 review). The ABNF allows elements in
/// any order, so a service before a key still resolves.
/// </summary>
public class Numalgo2GrammarTests
{
    private readonly DefaultKeyGenerator _keyGen = new();

    private (string Key, string Service) Elements()
    {
        using var key = _keyGen.Generate(KeyType.Ed25519);
        var multikey = Multibase.Encode(Multicodec.Prefix(KeyType.Ed25519.GetMulticodec(), key.PublicKey), MultibaseEncoding.Base58Btc);
        var service = Convert.ToBase64String(Encoding.UTF8.GetBytes("{\"t\":\"dm\",\"s\":{\"uri\":\"https://example.com/a\"}}"))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return (multikey, service);
    }

    [Theory]
    [InlineData("did:peer:2..V{k}.S{s}")]
    [InlineData("did:peer:2.V{k}..S{s}")]
    [InlineData("did:peer:2.V{k}.S{s}.")]
    [InlineData("did:peer:2.V{k}.S{s}...")]
    [InlineData("did:peer:2xV{k}.S{s}")]
    [InlineData("did:peer:2-V{k}.S{s}")]
    [InlineData("did:peer:2_V{k}.S{s}")]
    [InlineData("did:peer:2:V{k}.S{s}")]
    [InlineData("did:peer:2.")]
    public async Task OutsideTheAbnf_IsInvalidDid(string template)
    {
        var (key, service) = Elements();
        var method = new DidPeerMethod(_keyGen);

        var canonical = await method.ResolveAsync($"did:peer:2.V{key}.S{service}");
        var alias = await method.ResolveAsync(template.Replace("{k}", key).Replace("{s}", service));

        canonical.ResolutionMetadata.Error.Should().BeNull();
        alias.ResolutionMetadata.Error.Should().Be("invalidDid", template);
    }

    [Fact]
    public async Task ServiceBeforeKey_IsAllowedByTheAbnf_AndResolves()
    {
        var (key, service) = Elements();

        var resolved = await new DidPeerMethod(_keyGen).ResolveAsync($"did:peer:2.S{service}.V{key}");

        resolved.ResolutionMetadata.Error.Should().BeNull();
    }
}
