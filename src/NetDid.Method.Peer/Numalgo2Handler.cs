using NetCid;
using NetDid.Core;
using NetCrypto;
using NetDid.Core.Model;
using NetDid.Core.Serialization;

namespace NetDid.Method.Peer;

/// <summary>
/// Numalgo 2: inline keys and services encoded in the DID string.
/// Purpose prefixes per the DIF peer-DID spec:
/// A = assertion, E = key agreement (encryption), V = authentication (verification),
/// I = capability invocation, D = capability delegation, S = service.
/// </summary>
internal sealed class Numalgo2Handler
{
    public DidCreateResult Create(DidPeerCreateOptions options)
    {
        // Each caller list is read exactly once, and the DID built from that one read is the only
        // representation: the returned document is that DID resolved. Encoding, validation and the
        // result therefore cannot disagree, whatever a caller IReadOnlyList returns on another
        // read (PR #149 review round 2).
        var segments = new List<string>();

        foreach (var keyPurpose in options.Keys ?? [])
        {
            if (keyPurpose?.Key is null)
                throw new ArgumentException("Numalgo 2 Keys contains a null entry or key.");
            var multibaseKey = keyPurpose.Key.MultibasePublicKey;
            // '.' separates did:peer:2 segments, so a key string containing it would add keys or
            // services the caller never declared (issue #145).
            if (string.IsNullOrEmpty(multibaseKey) || multibaseKey.Contains('.'))
                throw new ArgumentException(
                    "A did:peer:2 key's MultibasePublicKey must be one multibase value, without '.'.");
            multibaseKey = CompressUncompressedEcKey(multibaseKey);

            var prefix = keyPurpose.Purpose switch
            {
                PeerPurpose.Assertion => 'A',
                PeerPurpose.KeyAgreement => 'E',
                PeerPurpose.Authentication => 'V',
                PeerPurpose.CapabilityInvocation => 'I',
                PeerPurpose.CapabilityDelegation => 'D',
                _ => throw new ArgumentOutOfRangeException()
            };
            segments.Add($"{prefix}{multibaseKey}");
        }

        if (segments.Count == 0)
            throw new ArgumentException("Numalgo 2 requires at least one key in Keys.");

        foreach (var service in options.Services ?? [])
        {
            var encoded = Numalgo2ServiceEncoder.Encode(service);
            segments.Add($"S{encoded}");
        }

        var did = "did:peer:2." + string.Join(".", segments);
        DidDocument doc;
        try
        {
            // Resolve runs the DID Core producer checks (id and URI syntax, unique service ids),
            // so NetDid never mints a DID whose document it could not serialize (issue #145).
            doc = Resolve(did, did["did:peer:".Length..]);
        }
        catch (Exception ex) when (ex is not (ArgumentException or TypeInitializationException
            or DllNotFoundException or EntryPointNotFoundException or BadImageFormatException))
        {
            throw new ArgumentException(
                "The keys and services do not encode a resolvable did:peer:2 document.", ex);
        }

        return new DidCreateResult
        {
            Did = new Did(did),
            DidDocument = doc
        };
    }

    public DidDocument Resolve(string did, string methodSpecificId)
    {
        // The ABNF is "did:peer:2" 1*element, with element = "." ( key / service ): every element is
        // introduced by '.', and none is empty. Accepting another separator or an empty element gave
        // one document several DID strings. (The ABNF allows elements in any order, so order is not
        // checked.)
        if (methodSpecificId.Length < 3 || methodSpecificId[1] != '.')
            throw new FormatException("A did:peer:2 identifier is '2' followed by '.'-separated elements.");
        var body = methodSpecificId[2..];
        var segments = body.Split('.');

        var verificationMethods = new List<VerificationMethod>();
        var authentication = new List<VerificationRelationshipEntry>();
        var assertionMethod = new List<VerificationRelationshipEntry>();
        var keyAgreement = new List<VerificationRelationshipEntry>();
        var capabilityInvocation = new List<VerificationRelationshipEntry>();
        var capabilityDelegation = new List<VerificationRelationshipEntry>();
        var services = new List<Service>();
        var didValue = new Did(did);
        int keyIndex = 1;  // 1-based per spec
        int autoServiceIndex = 0; // tracks auto-generated service IDs

        foreach (var segment in segments)
        {
            if (segment.Length == 0)
                throw new FormatException("A did:peer:2 element must not be empty.");

            var purposeChar = segment[0];
            var rest = segment[1..];

            switch (purposeChar)
            {
                case 'A':
                {
                    var vm = DecodeKeySegment(rest, didValue, ref keyIndex);
                    verificationMethods.Add(vm);
                    assertionMethod.Add(VerificationRelationshipEntry.FromReference(vm.Id));
                    break;
                }
                case 'E':
                {
                    var vm = DecodeKeySegment(rest, didValue, ref keyIndex);
                    verificationMethods.Add(vm);
                    keyAgreement.Add(VerificationRelationshipEntry.FromReference(vm.Id));
                    break;
                }
                case 'V':
                {
                    var vm = DecodeKeySegment(rest, didValue, ref keyIndex);
                    verificationMethods.Add(vm);
                    authentication.Add(VerificationRelationshipEntry.FromReference(vm.Id));
                    break;
                }
                case 'I':
                {
                    var vm = DecodeKeySegment(rest, didValue, ref keyIndex);
                    verificationMethods.Add(vm);
                    capabilityInvocation.Add(VerificationRelationshipEntry.FromReference(vm.Id));
                    break;
                }
                case 'D':
                {
                    var vm = DecodeKeySegment(rest, didValue, ref keyIndex);
                    verificationMethods.Add(vm);
                    capabilityDelegation.Add(VerificationRelationshipEntry.FromReference(vm.Id));
                    break;
                }
                case 'S':
                {
                    var service = Numalgo2ServiceEncoder.Decode(rest, ref autoServiceIndex);
                    services.Add(service);
                    break;
                }
                default:
                    throw new InvalidOperationException($"Unknown purpose prefix: {purposeChar}");
            }
        }

        var document = new DidDocument
        {
            Id = didValue,
            VerificationMethod = verificationMethods.Count > 0 ? verificationMethods : null,
            Authentication = authentication.Count > 0 ? authentication : null,
            AssertionMethod = assertionMethod.Count > 0 ? assertionMethod : null,
            KeyAgreement = keyAgreement.Count > 0 ? keyAgreement : null,
            CapabilityInvocation = capabilityInvocation.Count > 0 ? capabilityInvocation : null,
            CapabilityDelegation = capabilityDelegation.Count > 0 ? capabilityDelegation : null,
            Service = services.Count > 0 ? services : null
        };
        // A resolved document obeys the same rules (W3C DID Core §5.4 requires a consumer to reject
        // duplicate service ids); a violation maps to invalidDid (issue #145).
        DidDocumentSerializer.ValidateForProduction(document);
        return document;
    }

    private static VerificationMethod DecodeKeySegment(string multibaseKey, Did controller, ref int keyIndex)
    {
        // Validate the embedded Multikey the same way did:key and numalgo 0 do:
        // decode multibase, decode multicodec, map to KeyType, length-check, EC point-check.
        // The outer resolver distinguishes malformed key data from dependency initialization failures.
        // The peer DID ABNF fixes transform = "z" (base58-btc); another multibase base would give
        // one key a second DID string.
        if (!multibaseKey.StartsWith('z'))
            throw new FormatException("A did:peer:2 key must be base58-btc (multibase prefix 'z').");
        var decoded = Multibase.Decode(multibaseKey);
        var (codec, rawKey) = Multicodec.Decode(decoded);
        var keyType = KeyTypeExtensions.FromMulticodec(codec);

        if (!keyType.IsValidKeyLength(rawKey.Length))
            throw new ArgumentException(
                $"Invalid key length {rawKey.Length} for {keyType} in numalgo 2 segment.");

        if (!keyType.IsValidEcPoint(rawKey))
            throw new ArgumentException(
                $"Invalid EC point for {keyType} in numalgo 2 segment.");

        var vmId = $"#key-{keyIndex}";
        var vm = new VerificationMethod
        {
            Id = vmId,
            Type = "Multikey",
            Controller = controller,
            PublicKeyMultibase = multibaseKey
        };
        keyIndex++;
        return vm;
    }

    /// <summary>
    /// did:peer:2 embeds EC keys as compressed SEC1, as numalgo 0 and did:key do. A signer may
    /// advertise a valid uncompressed point in base58btc (a third-party key store can keep that
    /// form), which resolution would refuse; re-encode it compressed. Every other value is returned
    /// unchanged for resolution to accept or refuse.
    /// </summary>
    private static string CompressUncompressedEcKey(string multibaseKey)
    {
        // Only base58btc, the encoding the did:peer spec uses, is rewritten, so the compressed and
        // uncompressed forms of one key give one DID. Another base is left as given, and this
        // DID's own resolution then refuses it (DecodeKeySegment).
        if (!multibaseKey.StartsWith('z'))
            return multibaseKey;

        KeyType keyType;
        byte[] rawKey;
        try
        {
            var (codec, key) = Multicodec.Decode(Multibase.Decode(multibaseKey));
            keyType = KeyTypeExtensions.FromMulticodec(codec);
            rawKey = key;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return multibaseKey;
        }

        if (keyType is not (KeyType.P256 or KeyType.P384 or KeyType.P521 or KeyType.Secp256k1)
            || rawKey is not [0x04, ..]
            || !keyType.IsValidEcPoint(rawKey))
            return multibaseKey;

        var compressed = keyType.NormalizeToCompressed(rawKey);
        return Multibase.Encode(
            Multicodec.Prefix(keyType.GetMulticodec(), compressed), MultibaseEncoding.Base58Btc);
    }
}
