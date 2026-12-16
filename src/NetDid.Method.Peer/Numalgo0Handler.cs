using NetCid;
using NetDid.Core;
using NetCrypto;
using NetDid.Core.Model;

namespace NetDid.Method.Peer;

/// <summary>
/// Numalgo 0: inception key only. Functionally identical to did:key but with did:peer:0 prefix.
/// </summary>
internal sealed class Numalgo0Handler
{
    private readonly IKeyGenerator _keyGenerator;

    public Numalgo0Handler(IKeyGenerator keyGenerator)
        => _keyGenerator = keyGenerator;

    public DidCreateResult Create(DidPeerCreateOptions options)
    {
        if (options.InceptionKeyType is null && options.ExistingKey is null)
            throw new ArgumentException("Numalgo 0 requires InceptionKeyType or ExistingKey.");

        byte[] publicKey;
        KeyType keyType;

        if (options.ExistingKey is not null)
        {
            keyType = options.ExistingKey.KeyType;
            if (options.InceptionKeyType.HasValue && options.InceptionKeyType.Value != keyType)
                throw new ArgumentException("ExistingKey.KeyType must match InceptionKeyType.");
            publicKey = options.ExistingKey.PublicKey.ToArray();
        }
        else
        {
            keyType = options.InceptionKeyType!.Value;
            using var keyPair = _keyGenerator.Generate(keyType);
            publicKey = keyPair.PublicKey;
        }

        // Validate the original point because SEC1 compression discards the Y coordinate.
        var encodedKey = keyType.IsValidEcPoint(publicKey) ? keyType.NormalizeToCompressed(publicKey) : null;
        if (encodedKey is null || !keyType.IsValidKeyLength(encodedKey.Length))
            throw new ArgumentException($"The public key is invalid for {keyType}.", nameof(options));

        var multibaseKey = BuildMultibase(keyType, encodedKey);
        var did = $"did:peer:0{multibaseKey}";

        var doc = BuildDocument(did, keyType, encodedKey, multibaseKey);
        return new DidCreateResult
        {
            Did = new Did(did),
            DidDocument = doc
        };
    }

    public DidDocument Resolve(string did, string methodSpecificId)
    {
        // methodSpecificId starts with '0', skip it to get the multibase portion
        var multibaseKey = methodSpecificId[1..];
        // The peer DID ABNF fixes transform = "z" (base58-btc); another multibase base would give
        // one key a second DID string.
        if (!multibaseKey.StartsWith('z'))
            throw new FormatException("A did:peer:0 key must be base58-btc (multibase prefix 'z').");
        var decoded = Multibase.Decode(multibaseKey);
        var (codec, rawKey) = Multicodec.Decode(decoded);
        var keyType = KeyTypeExtensions.FromMulticodec(codec);

        if (!keyType.IsValidKeyLength(rawKey.Length) || !keyType.IsValidEcPoint(rawKey))
            throw new FormatException($"Invalid {keyType} public key in did:peer:0.");

        return BuildDocument(did, keyType, rawKey, multibaseKey);
    }

    private DidDocument BuildDocument(string did, KeyType keyType, byte[] rawPublicKey, string multibaseKey)
    {
        var vmId = $"{did}#{multibaseKey}";
        var didValue = new Did(did);

        var vm = new VerificationMethod
        {
            Id = vmId,
            Type = "Multikey",
            Controller = didValue,
            PublicKeyMultibase = multibaseKey
        };

        var vmRef = VerificationRelationshipEntry.FromReference(vmId);
        var verificationMethods = new List<VerificationMethod> { vm };

        List<VerificationRelationshipEntry>? authentication = null;
        List<VerificationRelationshipEntry>? assertionMethod = null;
        List<VerificationRelationshipEntry>? capabilityInvocation = null;
        List<VerificationRelationshipEntry>? capabilityDelegation = null;
        List<VerificationRelationshipEntry>? keyAgreement = null;

        if (keyType == KeyType.X25519)
        {
            keyAgreement = [vmRef];
        }
        else if (keyType is KeyType.Bls12381G1 or KeyType.Bls12381G2)
        {
            assertionMethod = [vmRef];
            capabilityInvocation = [vmRef];
        }
        else
        {
            authentication = [vmRef];
            assertionMethod = [vmRef];
            capabilityInvocation = [vmRef];
            capabilityDelegation = [vmRef];
        }

        // Ed25519: derive X25519 key agreement
        if (keyType == KeyType.Ed25519)
        {
            var x25519Ref = _keyGenerator.DeriveX25519PublicKeyFromEd25519(rawPublicKey);
            var x25519MultibaseKey = x25519Ref.MultibasePublicKey;
            var x25519VmId = $"{did}#{x25519MultibaseKey}";

            verificationMethods.Add(new VerificationMethod
            {
                Id = x25519VmId,
                Type = "Multikey",
                Controller = didValue,
                PublicKeyMultibase = x25519MultibaseKey
            });
            keyAgreement = [VerificationRelationshipEntry.FromReference(x25519VmId)];
        }

        return new DidDocument
        {
            Id = didValue,
            VerificationMethod = verificationMethods,
            Authentication = authentication,
            AssertionMethod = assertionMethod,
            CapabilityInvocation = capabilityInvocation,
            CapabilityDelegation = capabilityDelegation,
            KeyAgreement = keyAgreement
        };
    }

    private static string BuildMultibase(KeyType keyType, byte[] publicKey)
    {
        var prefixed = Multicodec.Prefix(keyType.GetMulticodec(), publicKey);
        return Multibase.Encode(prefixed, MultibaseEncoding.Base58Btc);
    }
}
