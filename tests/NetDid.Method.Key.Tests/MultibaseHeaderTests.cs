using AwesomeAssertions;
using NetCid;
using NetCrypto;
using NetDid.Method.Key;

namespace NetDid.Method.Key.Tests;

/// <summary>
/// did:key v0.9, Signature Method Creation Algorithm step 3: "If the first character of
/// multibaseValue is not the multibase header listed for the multicodecValue, an invalidDid error
/// MUST be raised, so that each public key has exactly one did:key value." Every key type NetDid
/// supports is listed with header 'z'. Resolution used to decode any multibase base, so one key had
/// several did:key strings.
/// </summary>
public class MultibaseHeaderTests
{
    [Theory]
    [InlineData(KeyType.Ed25519, MultibaseEncoding.Base64Url)]
    [InlineData(KeyType.Ed25519, MultibaseEncoding.Base32Lower)]
    [InlineData(KeyType.Ed25519, MultibaseEncoding.Base32Upper)]
    [InlineData(KeyType.Ed25519, MultibaseEncoding.Base36Lower)]
    [InlineData(KeyType.Ed25519, MultibaseEncoding.Base36Upper)]
    [InlineData(KeyType.P256, MultibaseEncoding.Base64Url)]
    [InlineData(KeyType.Secp256k1, MultibaseEncoding.Base32Lower)]
    public async Task MethodSpecificIdInAnotherBase_IsInvalidDid(KeyType keyType, MultibaseEncoding encoding)
    {
        var generator = new DefaultKeyGenerator();
        using var key = generator.Generate(keyType);
        var prefixed = Multicodec.Prefix(keyType.GetMulticodec(), key.PublicKey);
        var method = new DidKeyMethod(generator);

        var canonical = await method.ResolveAsync("did:key:" + Multibase.Encode(prefixed, MultibaseEncoding.Base58Btc));
        var alias = await method.ResolveAsync("did:key:" + Multibase.Encode(prefixed, encoding));

        canonical.ResolutionMetadata.Error.Should().BeNull();
        alias.ResolutionMetadata.Error.Should().Be("invalidDid");
    }
}
