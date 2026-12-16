using System.Security.Cryptography;
using System.Text;
using AwesomeAssertions;
using NetCid;
using NetCrypto;
using NetDid.Core.Resolution;
using NetDid.Method.Peer;

namespace NetDid.Method.Peer.Tests;

/// <summary>
/// End to end through a hash-bound did:peer:4 document. A <c>publicKeyJwk</c> with both <c>"x"</c>
/// (key A) and <c>"X"</c> (key B) used to resolve, and NetDid's resolver returned key B, so a
/// signature by B verified for <c>#key-1</c> while every case-sensitive JSON consumer reads key A.
/// It now fails closed like any other did:peer:4 document that does not parse (<c>notFound</c>, with
/// no document; issue #145's contract); the same document with one <c>"x"</c> still resolves.
/// </summary>
public class JwkMemberNameCaseTests
{
    private static string B64(byte[] bytes) => Multibase.Encode(bytes, MultibaseEncoding.Base64Url, includePrefix: false);

    private static string LongFormPeer4(string inputDocJson)
    {
        var longForm = Multibase.Encode(
            Multicodec.Prefix(0x0200, Encoding.UTF8.GetBytes(inputDocJson)), MultibaseEncoding.Base58Btc);
        var shortForm = Multibase.Encode(
            Multihash.Encode(0x12, SHA256.HashData(Encoding.UTF8.GetBytes(longForm))), MultibaseEncoding.Base58Btc);
        return $"did:peer:4{shortForm}:{longForm}";
    }

    private static string DocWithJwk(string jwkMembers) =>
        "{\"@context\":[\"https://www.w3.org/ns/did/v1\",\"https://w3id.org/security/suites/jws-2020/v1\"]," +
        "\"verificationMethod\":[{\"id\":\"#key-1\",\"type\":\"JsonWebKey2020\",\"publicKeyJwk\":{" + jwkMembers + "}}]," +
        "\"authentication\":[\"#key-1\"],\"assertionMethod\":[\"#key-1\"]}";

    [Theory]
    [InlineData("X")]
    [InlineData("keys")]
    [InlineData("Pub")]
    public async Task Peer4_JwkNamingASecondKey_FailsClosed(string member)
    {
        var generator = new DefaultKeyGenerator();
        using var keyA = generator.Generate(KeyType.Ed25519);
        using var keyB = generator.Generate(KeyType.Ed25519);
        var second = member == "X"
            ? $"\"X\":\"{B64(keyB.PublicKey)}\""
            : $"\"{member}\":{{\"x\":\"{B64(keyB.PublicKey)}\"}}";

        var resolved = await new DidPeerMethod(generator).ResolveAsync(LongFormPeer4(DocWithJwk(
            $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{B64(keyA.PublicKey)}\",{second}")));

        resolved.DidDocument.Should().BeNull("no document means no key to substitute");
        resolved.ResolutionMetadata.Error.Should().Be("notFound");
    }

    [Fact]
    public async Task Peer4_JwkWithXAndCapitalX_FailsClosed()
    {
        var generator = new DefaultKeyGenerator();
        using var keyA = generator.Generate(KeyType.Ed25519);
        using var keyB = generator.Generate(KeyType.Ed25519);
        var method = new DidPeerMethod(generator);

        var control = await method.ResolveAsync(LongFormPeer4(DocWithJwk(
            $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{B64(keyA.PublicKey)}\"")));
        var equivocating = await method.ResolveAsync(LongFormPeer4(DocWithJwk(
            $"\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{B64(keyA.PublicKey)}\",\"X\":\"{B64(keyB.PublicKey)}\"")));

        control.ResolutionMetadata.Error.Should().BeNull();
        var resolvedKey = await new DefaultVerificationMethodResolver(new DefaultDidUrlDereferencer(method))
            .ResolveKeyAsync(control.DidDocument!.VerificationMethod![0].Id);
        resolvedKey!.Value.PublicKey.Should().Equal(keyA.PublicKey);
        equivocating.DidDocument.Should().BeNull("no document means no key to substitute");
        equivocating.ResolutionMetadata.Error.Should().Be("notFound");
    }
}
