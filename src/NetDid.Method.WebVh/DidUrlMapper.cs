using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using NetCid;
using NetDid.Core.Parsing;

namespace NetDid.Method.WebVh;

/// <summary>
/// Validates did:webvh identifiers and maps them to HTTPS locations.
/// </summary>
public static partial class DidUrlMapper
{
    private const string MethodPrefix = "did:webvh:";
    private const string EncodedPortSeparator = "%3A";
    private const string PercentEncodedOctet = "%[0-9A-Fa-f]{2}";
    private const string DnsNameRequired = "The did:webvh host must be a fully qualified DNS name.";

    private static readonly IdnMapping DnsIdnMapping = new() { UseStd3AsciiRules = true };

    [GeneratedRegex(@"\A(?:[A-Za-z0-9-]|" + PercentEncodedOctet + @")+(?:\.(?:[A-Za-z0-9-]|" + PercentEncodedOctet + @")+)+\z")]
    private static partial Regex EncodedDnsName();

    [GeneratedRegex(@"\A(?:[A-Za-z0-9._-]|" + PercentEncodedOctet + @")+\z")]
    private static partial Regex EncodedPathSegment();

    /// <summary>Map a did:webvh DID to the HTTPS URL of its did.jsonl file.</summary>
    public static Uri MapToLogUrl(string did) => MapToHttpsUrl(did, "did.jsonl");

    /// <summary>Map a did:webvh DID to the HTTPS URL of its did-witness.json file.</summary>
    public static Uri MapToWitnessUrl(string did) => MapToHttpsUrl(did, "did-witness.json");

    /// <summary>
    /// Map a did:webvh DID to the HTTPS directory that contains its resources. A root
    /// DID uses the origin root.
    /// </summary>
    internal static Uri MapToResourceBaseUrl(string did) => MapToHttpsUrl(did, filename: null);

    /// <summary>Read the SCID component without applying the URL mapping rules.</summary>
    public static string ExtractScid(string did) => SplitIdentifier(did).Scid;

    /// <summary>Read the encoded domain component, including an optional port, as written in the DID.</summary>
    public static string ExtractDomain(string did) => SplitIdentifier(did).Domain;

    /// <summary>Read the optional encoded deployment path, joined with slashes.</summary>
    public static string? ExtractPath(string did) => SplitIdentifier(did).Path;

    internal static string GetSafeRejectionReason(Exception exception)
        => exception is IdentifierMappingException rejection
            ? rejection.Reason
            : "The identifier could not be mapped to an HTTPS URL.";

    // Creation validates the location before the SCID is computed. The unpublished
    // placeholder is never accepted by the public URL mappers.
    internal static string NormalizeCreateDomain(string domain, string? path)
    {
        _ = BuildHttpsUrl(domain, path, "did.jsonl");
        return domain.Replace("%3a", EncodedPortSeparator, StringComparison.Ordinal);
    }

    private static Uri MapToHttpsUrl(string did, string? filename)
    {
        var (scid, domain, path) = SplitIdentifier(did);
        if (scid.Length != 46
            || !Multibase.TryDecode("z" + scid, out var bytes, out _)
            || bytes.Length != 34
            || !Multihash.TryDecode(bytes, out var code, out var digest)
            || code != MultihashCode.Sha2_256
            || digest?.Length != 32)
        {
            throw new IdentifierMappingException("A did:webvh SCID must be a 46-character base58btc SHA-256 multihash.", nameof(did));
        }

        return BuildHttpsUrl(domain, path, filename);
    }

    private static Uri BuildHttpsUrl(string domain, string? path, string? filename)
    {
        var (host, port) = ValidateDomain(domain);
        var segments = ValidatePathSegments(path);
        var directory = filename is null ? "/" : "/.well-known/";
        if (segments.Length > 0)
            directory = "/" + string.Join('/', segments) + "/";

        var builder = new UriBuilder(Uri.UriSchemeHttps, host)
        {
            Port = port ?? -1,
            Path = directory + filename
        };
        var url = builder.Uri;
        if (url.HostNameType != UriHostNameType.Dns)
            throw new IdentifierMappingException(DnsNameRequired, nameof(domain));

        return url;
    }

    private static (string Host, int? Port) ValidateDomain(string domain)
    {
        ArgumentNullException.ThrowIfNull(domain);

        var separator = domain.IndexOf(EncodedPortSeparator, StringComparison.OrdinalIgnoreCase);
        var encodedHost = separator < 0 ? domain : domain[..separator];
        int? port = null;
        if (separator >= 0)
        {
            var encodedPort = domain.AsSpan(separator + EncodedPortSeparator.Length);
            if (encodedPort.Length is < 1 or > 5
                || encodedPort.ContainsAnyExceptInRange('0', '9')
                || !int.TryParse(encodedPort, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort)
                || parsedPort is < 1 or > 65535)
            {
                throw new IdentifierMappingException("A did:webvh port must contain one to five digits and be between 1 and 65535.", nameof(domain));
            }

            port = parsedPort;
        }

        if (!EncodedDnsName().IsMatch(encodedHost))
            throw new IdentifierMappingException("The did:webvh domain must contain at least two encoded DNS labels.", nameof(domain));

        var decodedHost = Uri.UnescapeDataString(encodedHost);
        if (decodedHost.Any(static c => char.IsControl(c) || char.IsWhiteSpace(c)
            || char.IsAscii(c) && !char.IsAsciiLetterOrDigit(c) && c is not ('.' or '-')))
        {
            throw new IdentifierMappingException("The did:webvh domain contains a disallowed character.", nameof(domain));
        }

        string host;
        try
        {
            host = DnsIdnMapping.GetAscii(decodedHost.Normalize());
        }
        catch (ArgumentException)
        {
            throw new IdentifierMappingException(DnsNameRequired, nameof(domain));
        }

        var labels = host.Split('.');
        if (host.Length > 253
            || labels.Length < 2
            || Array.Exists(labels, static label => label.Length is < 1 or > 63
                || label[0] == '-'
                || label[^1] == '-'
                || label.Any(static c => !char.IsAsciiLetterOrDigit(c) && c != '-'))
            || WebVhNetworkPolicy.IsLocalhost(host)
            || IPAddress.TryParse(host, out _))
        {
            throw new IdentifierMappingException(DnsNameRequired, nameof(domain));
        }

        return (host, port);
    }

    private static string[] ValidatePathSegments(string? path)
    {
        if (path is null)
            return [];

        var segments = path.Split('/');
        for (var index = 0; index < segments.Length; index++)
        {
            var segment = segments[index];
            if (!EncodedPathSegment().IsMatch(segment))
                throw new IdentifierMappingException("The did:webvh path must contain nonempty encoded segments.", nameof(path));

            var decoded = Uri.UnescapeDataString(segment);
            if (decoded is "." or ".."
                || char.IsWhiteSpace(decoded[0])
                || char.IsWhiteSpace(decoded[^1])
                || decoded.Any(IsUnsafePathSegmentChar))
            {
                throw new IdentifierMappingException("The did:webvh path contains a disallowed segment.", nameof(path));
            }

            segments[index] = Uri.EscapeDataString(decoded);
        }

        return segments;
    }

    private static bool IsUnsafePathSegmentChar(char c)
        => char.IsControl(c) || c is ' ' or '/' or '\\' or '?' or '#' or '<' or '>' or '"' or '\'' or '%';

    private static (string Scid, string Domain, string? Path) SplitIdentifier(string did)
    {
        var methodSpecificId = DidParser.ExtractMethodSpecificId(did);
        if (methodSpecificId is null || !did.StartsWith(MethodPrefix, StringComparison.Ordinal))
            throw new IdentifierMappingException("Expected a bare did:webvh identifier.", nameof(did));

        var parts = methodSpecificId.Split(':');
        if (parts.Length < 2)
            throw new IdentifierMappingException("A did:webvh identifier requires a domain.", nameof(did));

        var path = parts.Length > 2 ? string.Join('/', parts, 2, parts.Length - 2) : null;
        return (parts[0], parts[1], path);
    }

    // Only messages assigned by this validator may be included in resolver warnings.
    private sealed class IdentifierMappingException(string reason, string parameterName)
        : ArgumentException(reason, parameterName)
    {
        public string Reason { get; } = reason;
    }
}
