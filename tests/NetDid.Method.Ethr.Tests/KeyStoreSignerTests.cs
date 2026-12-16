using AwesomeAssertions;
using NetCrypto;
using NetDid.Core.Exceptions;
using NetDid.Method.Ethr.Crypto;
using NetDid.Method.Ethr.Emulator;
using NetDid.Method.Ethr.Rpc;
using Xunit;

namespace NetDid.Method.Ethr.Tests;

/// <summary>
/// did:ethr writes driven by a key-store signer (NetCrypto 2.0's <see cref="ICapableKeyStore"/>),
/// the HSM/KMS path for the <see cref="IRecoverableDigestSigner"/> controller key. NetCrypto owns
/// and tests the store; these tests pin net-did's seam: a secp256k1 store signer is a recoverable
/// digest signer whose transactions land, and a signer bound to a deleted key instance fails
/// before anything is broadcast.
/// </summary>
public class KeyStoreSignerTests
{
    private const string Registry = "0x03d5003bf0e79c5f5223588f347eba39afbc3818";
    private const string Alias = "ethr-controller-key";

    private static CapableInMemoryKeyStore NewStore()
        => new(new DefaultKeyGenerator(), new DefaultCryptoProvider());

    private static KeyOperationId NewOperationId() => new(Guid.NewGuid().ToString("N"));

    private static DidEthrMethod MethodFor(IEthereumRpcClient client)
        => new(
            new SingleNetworkRpcFactory("sepolia", client),
            [KnownNetworks.Sepolia with { RpcUrl = "http://emulated.local" }],
            new DefaultKeyGenerator());

    private static DidEthrServiceAttribute Hub()
        => new() { ServiceType = "Hub", ServiceEndpoint = "https://hub.example.com" };

    private static async Task<(IRecoverableDigestSigner Signer, KeyInstanceId InstanceId)> GenerateSignerAsync(
        ICapableKeyStore store)
    {
        var created = await store.GenerateAsync(
            new KeyGenerateRequest(NewOperationId(), Alias, KeyType.Secp256k1));
        var signer = await store.CreateSignerAsync(
            Alias, created.Info.InstanceId, KeyStoreAlgorithms.Es256K);
        return (signer.Should().BeAssignableTo<IRecoverableDigestSigner>().Subject, created.Info.InstanceId);
    }

    private static string AddressOf(IRecoverableDigestSigner signer)
        => EthereumAddress.FromCompressedPublicKey(signer.PublicKey.ToArray()).ToLowerInvariant();

    [Fact]
    public async Task Secp256k1StoreSigner_UpdateLandsOnChainAndResolves()
    {
        using var store = NewStore();
        var (signer, _) = await GenerateSignerAsync(store);
        var chain = new EmulatedEthereumChain(Registry);
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{AddressOf(signer)}";

        await method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = signer,
            AddServices = [Hub()]
        });
        var resolved = await method.ResolveAsync(did);

        resolved.ResolutionMetadata.Error.Should().BeNull();
        resolved.DidDocument!.Service.Should().ContainSingle()
            .Which.Type.Should().Be("Hub");
    }

    [Fact]
    public async Task StaleStoreSigner_AfterAliasIsRecreated_UpdateFailsBeforeBroadcast()
    {
        using var store = NewStore();
        var (staleSigner, staleInstance) = await GenerateSignerAsync(store);
        var chain = new EmulatedEthereumChain(Registry);
        var method = MethodFor(chain);
        var did = $"did:ethr:sepolia:{AddressOf(staleSigner)}";

        // Rotate the key behind the alias. 1.x's alias-only signer would have signed with the new
        // key, which the pipeline would then reject only after recovering a foreign address.
        var deleted = await store.DeleteAsync(new KeyDeleteRequest(NewOperationId(), Alias, staleInstance));
        deleted.Deleted.Should().BeTrue();
        await store.GenerateAsync(new KeyGenerateRequest(NewOperationId(), Alias, KeyType.Secp256k1));
        var blockBefore = chain.CurrentBlockNumber;

        var act = () => method.UpdateAsync(did, new DidEthrUpdateOptions
        {
            ControllerKey = staleSigner,
            AddServices = [Hub()]
        });

        // did:ethr reports a signer fault as EthereumInteractionException; the store's
        // KeyNotFoundException is the cause. Signing fails before a transaction hash exists, so
        // the evidence keys may be absent (DidEthrMethod.LandedTransactionsKey docs) but must not
        // name any transaction.
        var thrown = (await act.Should().ThrowAsync<EthereumInteractionException>()).Which;
        thrown.InnerException.Should().BeOfType<KeyNotFoundException>();
        (thrown.Data[DidEthrMethod.LandedTransactionsKey] as string[] ?? []).Should().BeEmpty();
        (thrown.Data[DidEthrMethod.InFlightTransactionsKey] as string[] ?? []).Should().BeEmpty();
        chain.CurrentBlockNumber.Should().Be(blockBefore, "nothing may be broadcast for a stale key");
        (await method.ResolveAsync(did)).DidDocument!.Service.Should().BeNullOrEmpty();
    }
}
