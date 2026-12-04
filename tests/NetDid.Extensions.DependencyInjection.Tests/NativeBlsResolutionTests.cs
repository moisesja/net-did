using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Loader;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Method.Key;
using NetDid.Method.Peer;

namespace NetDid.Extensions.DependencyInjection.Tests;

public sealed class NativeBlsResolutionTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task BlsInitializationFails_ResolveReturnsInternalError_AndCreatePropagatesFailure(bool hostOwnsResolver)
    {
        using var key = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var multibase = key.MultibasePublicKey;
        var context = new BlsFailureLoadContext();
        try
        {
            // Initialization failures are cached per assembly. Keep the failing dependency
            // and the resolution code that uses it separate from the normal test assemblies.
            if (hostOwnsResolver)
            {
                var bls = context.LoadFromAssemblyName(new AssemblyName("Nethermind.Crypto.Bls"));
                NativeLibrary.SetDllImportResolver(bls, (_, _, _) => IntPtr.Zero);
            }

            var assembly = context.LoadFromAssemblyPath(typeof(NativeBlsResolutionTests).Assembly.Location);
            var probeType = assembly.GetType(typeof(NativeBlsResolutionTests).FullName!)!;
            var resolve = probeType.GetMethod(nameof(ResolveBlsDids), BindingFlags.NonPublic | BindingFlags.Static)!
                .CreateDelegate<Func<string, Task<(string? Error, string? Message, bool HasDocument)[]>>>();
            var create = probeType.GetMethod(nameof(CreateBlsPeerDid), BindingFlags.NonPublic | BindingFlags.Static)!
                .CreateDelegate<Func<byte[], Task>>();

            var results = await resolve(multibase);

            if (!hostOwnsResolver)
                Assert.True(context.BlstLoadAttempted);
            Assert.All(results, result =>
            {
                Assert.Equal("internalError", result.Error);
                Assert.Equal("A dependency required for DID resolution could not be loaded or initialized.",
                    result.Message);
                Assert.False(result.HasDocument);
            });
            await Assert.ThrowsAsync<TypeInitializationException>(() => create(key.PublicKey));
        }
        finally
        {
            context.Unload();
        }
    }

    private static async Task<(string? Error, string? Message, bool HasDocument)[]> ResolveBlsDids(string multibase)
    {
        var keyGen = new DefaultKeyGenerator();
        var didKey = new DidKeyMethod(keyGen);
        var didPeer = new DidPeerMethod(keyGen);
        var results = await Task.WhenAll(
            didKey.ResolveAsync($"did:key:{multibase}"),
            didPeer.ResolveAsync($"did:peer:0{multibase}"),
            didPeer.ResolveAsync($"did:peer:2.A{multibase}"));
        return Array.ConvertAll(results, ReadResult);
    }

    private static async Task CreateBlsPeerDid(byte[] publicKey)
    {
        using var signer = new KeyPairSigner(new KeyPair
        {
            KeyType = KeyType.Bls12381G2,
            PublicKey = publicKey,
            PrivateKey = new byte[32]
        }, new DefaultCryptoProvider());
        var didPeer = new DidPeerMethod(new DefaultKeyGenerator());
        await didPeer.CreateAsync(new DidPeerCreateOptions
        {
            Numalgo = PeerNumalgo.Two,
            Keys = [new PeerKeyPurpose(signer, PeerPurpose.Assertion)]
        });
    }

    private static (string? Error, string? Message, bool HasDocument) ReadResult(DidResolutionResult result) =>
        (result.ResolutionMetadata.Error,
         result.ResolutionMetadata.AdditionalProperties?.GetValueOrDefault("message") as string,
         result.DidDocument is not null);

    private sealed class BlsFailureLoadContext() : AssemblyLoadContext(isCollectible: true)
    {
        public bool BlstLoadAttempted { get; private set; }

        protected override Assembly? Load(AssemblyName assemblyName) => assemblyName.Name switch
        {
            "NetCrypto" or "Nethermind.Crypto.Bls" => LoadFromTestOutput(assemblyName.Name),
            { } name when name.StartsWith("NetDid.", StringComparison.Ordinal) => LoadFromTestOutput(name),
            _ => null
        };

        protected override IntPtr LoadUnmanagedDll(string unmanagedDllName)
        {
            if (Path.GetFileName(unmanagedDllName) is not ("blst" or "blst.dll" or "libblst.so" or "libblst.dylib"))
                return IntPtr.Zero;

            BlstLoadAttempted = true;
            throw new DllNotFoundException("Simulated missing blst native library.");
        }

        private Assembly LoadFromTestOutput(string name) =>
            LoadFromAssemblyPath(Path.Combine(AppContext.BaseDirectory, name + ".dll"));
    }
}
