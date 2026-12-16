using System.Text;
using AwesomeAssertions;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Method.WebVh;

namespace NetDid.Method.WebVh.Tests;

/// <summary>
/// did:webvh driven by a key-store signer (NetCrypto 2.0's <see cref="ICapableKeyStore"/>), which
/// is the HSM/KMS integration path the README documents. NetCrypto owns and tests the store
/// itself; these tests pin net-did's seam: a store-backed <see cref="ISigner"/> must sign log
/// entries that verify on resolution, and a signer bound to a deleted key instance must fail the
/// write rather than sign with whatever key now holds the alias.
/// </summary>
public class KeyStoreSignerTests
{
    private const string Alias = "webvh-update-key";

    private readonly AutoAdvanceTimeProvider _clock = new(
        WebVhTimestamp.TruncateToWholeSecond(DateTimeOffset.UtcNow));

    private static CapableInMemoryKeyStore NewStore()
        => new(new DefaultKeyGenerator(), new DefaultCryptoProvider());

    private static KeyOperationId NewOperationId() => new(Guid.NewGuid().ToString("N"));

    private static async Task<(ISigner Signer, KeyInstanceId InstanceId)> GenerateSignerAsync(
        ICapableKeyStore store)
    {
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(NewOperationId(), Alias, KeyType.Ed25519));
        var signer = await store.CreateSignerAsync(
            Alias, created.Info.InstanceId, KeyStoreAlgorithms.Ed25519);
        return (signer, created.Info.InstanceId);
    }

    [Fact]
    public async Task StoreSigner_CreateUpdateResolve_LogEntriesVerify()
    {
        using var store = NewStore();
        var (signer, _) = await GenerateSignerAsync(store);
        var http = new MockWebVhHttpClient();
        var method = new DidWebVhMethod(http) { Clock = _clock };

        var created = await method.CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com",
            UpdateKey = signer
        });
        var did = created.Did.Value;
        var updatedDocument = created.DidDocument with
        {
            Service =
            [
                new Service
                {
                    Id = $"{did}#hub",
                    Type = "Hub",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://hub.example.com")
                }
            ]
        };
        var updated = await method.UpdateAsync(did, new DidWebVhUpdateOptions
        {
            CurrentLogContent = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]),
            SigningKey = signer,
            NewDocument = updatedDocument
        });
        http.SetLogResponse(
            DidUrlMapper.MapToLogUrl(did),
            Encoding.UTF8.GetBytes((string)updated.Artifacts![DidWebVhArtifacts.DidJsonl]));

        var resolved = await method.ResolveAsync(did);

        resolved.ResolutionMetadata.Error.Should().BeNull();
        resolved.DocumentMetadata!.VersionId.Should().StartWith("2-");
        resolved.DidDocument!.Service.Should().ContainSingle(service => service.Type == "Hub");
    }

    [Fact]
    public async Task StaleStoreSigner_AfterAliasIsRecreated_UpdateFailsWithoutSigning()
    {
        using var store = NewStore();
        var (staleSigner, staleInstance) = await GenerateSignerAsync(store);
        var method = new DidWebVhMethod(new MockWebVhHttpClient()) { Clock = _clock };
        var created = await method.CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com",
            UpdateKey = staleSigner
        });

        // Rotate the key behind the alias: the DID's authorized key is gone, and a different key
        // now answers to the same alias. 1.x's alias-only signer would have signed with it.
        var deleted = await store.DeleteAsync(new KeyDeleteRequest(NewOperationId(), Alias, staleInstance));
        deleted.Deleted.Should().BeTrue();
        await store.GenerateAsync(new KeyGenerateRequest(NewOperationId(), Alias, KeyType.Ed25519));

        // Read outside the act: a missing artifact would also be a KeyNotFoundException.
        var log = Encoding.UTF8.GetBytes((string)created.Artifacts![DidWebVhArtifacts.DidJsonl]);

        var act = () => method.UpdateAsync(created.Did.Value, new DidWebVhUpdateOptions
        {
            CurrentLogContent = log,
            SigningKey = staleSigner,
            NewDocument = created.DidDocument
        });

        // The store names the alias whose instance is gone; a dictionary miss would not.
        (await act.Should().ThrowAsync<KeyNotFoundException>()).Which.Message.Should().Contain(Alias);
    }
}
