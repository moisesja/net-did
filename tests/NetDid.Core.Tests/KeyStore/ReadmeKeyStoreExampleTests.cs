using AwesomeAssertions;
using NetCrypto;

namespace NetDid.Core.Tests.KeyStore;

/// <summary>
/// Runs the README's "Key Store" example. NetCrypto 2.0 removed the alias-only key-store API the
/// README used to show, and nothing caught the drift because no test ran the snippet. Keep the
/// body of <see cref="ReadmeExample_SignsWithAStoreBoundSigner"/> in step with the README.
/// The store's own semantics are NetCrypto's to test; the DID-method seams are covered by
/// <c>KeyStoreSignerTests</c> in the did:webvh and did:ethr test projects.
/// </summary>
public class ReadmeKeyStoreExampleTests
{
    /// <summary>
    /// The statements of <see cref="ReadmeExample_SignsWithAStoreBoundSigner"/> between its snippet
    /// markers, as the README shows them. <see cref="ReadmeKeyStoreBlock_MatchesTheTestedSnippet"/>
    /// fails when the README's block changes without this test.
    /// </summary>
    private const string Snippet = """
        using NetCrypto;

        using var store = new CapableInMemoryKeyStore(keyGen, crypto);

        var created = await store.GenerateAsync(new KeyGenerateRequest(
            new KeyOperationId(Guid.NewGuid().ToString("N")), "my-signing-key", KeyType.Ed25519));

        ISigner signer = await store.CreateSignerAsync(
            "my-signing-key", created.Info.InstanceId, KeyStoreAlgorithms.Ed25519);
        byte[] sig = await signer.SignAsync("payload"u8.ToArray());
        """;

    [Fact]
    public void ReadmeKeyStoreBlock_MatchesTheTestedSnippet()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "netdid.sln")))
            directory = directory.Parent;
        directory.Should().NotBeNull("the test runs from inside the repository");
        var readme = File.ReadAllLines(Path.Combine(directory!.FullName, "README.md"));

        var section = Array.FindIndex(readme, line => line == "## Key Store");
        section.Should().BeGreaterThan(-1, "the README has a Key Store section");
        var open = Array.FindIndex(readme, section, line => line == "```csharp");
        var close = Array.FindIndex(readme, open + 1, line => line == "```");
        var block = string.Join("\n", readme[(open + 1)..close]);

        block.Should().Be(Snippet.ReplaceLineEndings("\n"));
    }

    [Fact]
    public async Task ReadmeExample_SignsWithAStoreBoundSigner()
    {
        var keyGen = new DefaultKeyGenerator();
        var crypto = new DefaultCryptoProvider();

        // ---- README "Key Store" snippet, verbatim ----
        using var store = new CapableInMemoryKeyStore(keyGen, crypto);

        var created = await store.GenerateAsync(new KeyGenerateRequest(
            new KeyOperationId(Guid.NewGuid().ToString("N")), "my-signing-key", KeyType.Ed25519));

        ISigner signer = await store.CreateSignerAsync(
            "my-signing-key", created.Info.InstanceId, KeyStoreAlgorithms.Ed25519);
        byte[] sig = await signer.SignAsync("payload"u8.ToArray());
        // ---- end of snippet ----

        crypto.Verify(KeyType.Ed25519, created.Info.PublicKey, "payload"u8.ToArray(), sig).Should().BeTrue();
        signer.PublicKey.ToArray().Should().Equal(created.Info.PublicKey);
    }

    [Fact]
    public async Task ReadmeClaim_StaleSignerThrowsKeyNotFoundAfterAliasIsRecreated()
    {
        using var store = new CapableInMemoryKeyStore(new DefaultKeyGenerator(), new DefaultCryptoProvider());
        var first = await store.GenerateAsync(new KeyGenerateRequest(
            new KeyOperationId(Guid.NewGuid().ToString("N")), "my-signing-key", KeyType.Ed25519));
        var signer = await store.CreateSignerAsync(
            "my-signing-key", first.Info.InstanceId, KeyStoreAlgorithms.Ed25519);

        await store.DeleteAsync(new KeyDeleteRequest(
            new KeyOperationId(Guid.NewGuid().ToString("N")), "my-signing-key", first.Info.InstanceId));
        await store.GenerateAsync(new KeyGenerateRequest(
            new KeyOperationId(Guid.NewGuid().ToString("N")), "my-signing-key", KeyType.Ed25519));

        var act = () => signer.SignAsync("payload"u8.ToArray());

        await act.Should().ThrowAsync<KeyNotFoundException>();
    }
}
