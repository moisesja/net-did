using System.Globalization;
using System.Web;
using NetDid.Core.Model;
using NetDid.Core.Parsing;

namespace NetDid.Core.Resolution;

/// <summary>
/// Default implementation of <see cref="IDidUrlDereferencer"/>.
/// Implements the W3C §7.2 dereferencing algorithm.
/// </summary>
public sealed class DefaultDidUrlDereferencer : IDidUrlDereferencer
{
    private const string VersionIdParameter = "versionId";
    private const string VersionTimeParameter = "versionTime";
    private const string VersionNumberParameter = "versionNumber";
    private const string ServiceParameter = "service";
    private const string ServiceTypeParameter = "serviceType";
    private const string RelativeRefParameter = "relativeRef";

    private static readonly string[] SingleValuedQueryParameters =
        [VersionIdParameter, VersionTimeParameter, VersionNumberParameter, ServiceParameter, ServiceTypeParameter, RelativeRefParameter];

    private readonly IDidResolver _resolver;

    public DefaultDidUrlDereferencer(IDidResolver resolver)
        => _resolver = resolver;

    public async Task<DidUrlDereferencingResult> DereferenceAsync(
        string didUrl, DidUrlDereferencingOptions? options = null, CancellationToken ct = default)
    {
        var parsed = DidParser.ParseDidUrl(didUrl);
        if (parsed is null)
            return DidUrlDereferencingResult.Error("invalidDidUrl");

        var accept = options?.Accept ?? DidContentTypes.JsonLd;
        var queryParams = ParseQueryString(parsed.Query, out var duplicateNames);
        if (duplicateNames.Overlaps(SingleValuedQueryParameters))
            return DidUrlDereferencingResult.Error("invalidOptions");

        var versionId = queryParams.GetValueOrDefault(VersionIdParameter);
        var versionTime = queryParams.GetValueOrDefault(VersionTimeParameter);
        if (versionId is not null && versionTime is not null)
            return DidUrlDereferencingResult.Error("invalidOptions");

        int? versionNumber = null;
        if (queryParams.TryGetValue(VersionNumberParameter, out var ordinal))
        {
            if (versionId is not null || versionTime is not null
                || ordinal.AsSpan().ContainsAnyExceptInRange('0', '9')
                || !int.TryParse(ordinal, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                || number <= 0 || !_resolver.SupportsVersionNumber(parsed.Did))
            {
                return DidUrlDereferencingResult.Error("invalidOptions");
            }

            versionNumber = number;
        }

        // Step 1: Resolve the base DID with the requested version selectors.
        var resolutionOptions = new DidResolutionOptions
        {
            Accept = accept,
            VersionId = versionId,
            VersionTime = versionTime,
            VersionNumber = versionNumber
        };
        var resolution = await _resolver.ResolveAsync(parsed.Did, resolutionOptions, ct);
        if (resolution.DidDocument is null)
            return DidUrlDereferencingResult.Error(resolution.ResolutionMetadata.Error ?? "notFound");

        var doc = resolution.DidDocument;

        // Step 2a: Service endpoint selection by service id (§7.2 service query)
        if (queryParams.TryGetValue(ServiceParameter, out var serviceId))
        {
            var service = FindServiceById(doc, serviceId);
            if (service is null)
                return DidUrlDereferencingResult.Error("notFound");

            return BuildServiceResult(service, doc, parsed, queryParams, accept);
        }

        // Step 2b: Service endpoint selection by service type
        if (queryParams.TryGetValue(ServiceTypeParameter, out var serviceType))
        {
            var matchingServices = FindServicesByType(doc, serviceType);
            if (matchingServices.Count == 0)
                return DidUrlDereferencingResult.Error("notFound");

            // For text/uri-list, collect redirect URLs from ALL matching services
            if (accept == "text/uri-list")
            {
                var path = parsed.Path;
                var relativeRef = queryParams.GetValueOrDefault(RelativeRefParameter);
                var fragment = parsed.Fragment;
                var allUris = new List<string>();

                foreach (var svc in matchingServices)
                {
                    if (svc.ServiceEndpoint.IsUri)
                        allUris.Add(ConstructServiceUrl(svc.ServiceEndpoint, path, relativeRef, fragment));
                    else if (svc.ServiceEndpoint.IsSet)
                        allUris.AddRange(svc.ServiceEndpoint.Set!
                            .Where(ep => ep.IsUri)
                            .Select(ep => ConstructServiceUrl(ep, path, relativeRef, fragment)));
                }

                if (allUris.Count == 0)
                    return DidUrlDereferencingResult.Error("notFound");
                return DidUrlDereferencingResult.ServiceEndpointRedirect(
                    string.Join("\r\n", allUris));
            }

            // Only DID document content types are valid for non-redirect results
            if (!IsDidDocumentContentType(accept))
                return DidUrlDereferencingResult.Error("representationNotSupported");

            // Return a DID Document containing the matched service(s)
            var filteredDoc = new DidDocument { Id = doc.Id, Service = matchingServices.ToList() };
            return DidUrlDereferencingResult.Success(filteredDoc, accept);
        }

        // Step 3: A conventional #files service maps DID URL paths to external resources.
        // The special /whois path uses #whois directly rather than appending "/whois" to it.
        // did:webvh resolution materializes both implicit services; explicit definitions win.
        // Keep this method gate explicit until another DID method needs bare-path dispatch; at
        // that point the resolver contract should expose a capability instead of adding strings.
        if (parsed.Path is not null && parsed.Did.Method == "webvh")
            return BuildPathServiceResult(doc, parsed);

        // Step 4: Fragment → select the resource "<did><path>#<fragment>" from the DID Document. A
        // path is part of the resource's id: "<did>/k#x" is not "<did>#x" (issue #145).
        if (parsed.Fragment is not null)
        {
            var target = parsed.Path is null
                ? "#" + parsed.Fragment
                : DidParser.ComparableId(parsed.Path + "#" + parsed.Fragment, null);
            var resource = FindByFragment(doc, target, options?.VerificationRelationship);
            if (resource is null)
                return DidUrlDereferencingResult.Error("notFound");
            return DidUrlDereferencingResult.Success(resource, accept);
        }

        // DID Core does not assign generic semantics to a bare path. did:webvh is handled above.
        if (parsed.Path is not null)
            return DidUrlDereferencingResult.Error("notFound");

        // No path, fragment, or service query: return the full DID Document
        return DidUrlDereferencingResult.Success(
            resolution.DidDocument, accept,
            resolution.DocumentMetadata);
    }

    private static DidUrlDereferencingResult BuildPathServiceResult(DidDocument doc, DidUrl parsed)
    {
        var isWhois = string.Equals(parsed.Path, "/whois", StringComparison.Ordinal);
        var service = FindServiceById(doc, isWhois ? "whois" : "files");
        if (service is null)
            return DidUrlDereferencingResult.Error("notFound");

        // ParseDidUrl guarantees that a non-null path begins with '/'. Strip exactly that DID
        // URL separator so RFC 3986 resolution appends beneath a deployment-path endpoint rather
        // than treating it as an origin-rooted reference.
        var externalPath = isWhois ? null : parsed.Path![1..];
        if (externalPath is not null && ContainsControlCharacter(externalPath))
            return DidUrlDereferencingResult.Error("invalidDidUrl");

        // Force the stripped path to remain an RFC 3986 relative-path reference. Without this
        // prefix, a valid first segment containing ':' or extra leading slashes can be interpreted
        // as a new scheme or authority instead of content beneath the selected service endpoint.
        var externalUrl = parsed with
        {
            Path = externalPath is null ? null : "./" + externalPath
        };

        var endpointValues = service.ServiceEndpoint.IsUri
            ? new List<ServiceEndpointValue> { service.ServiceEndpoint }
            : service.ServiceEndpoint.IsSet
                ? service.ServiceEndpoint.Set!.ToList()
                : null;
        if (endpointValues is null || endpointValues.Count == 0)
            return DidUrlDereferencingResult.Error("invalidDid");

        var redirects = new List<string>(endpointValues.Count);
        foreach (var endpointValue in endpointValues)
        {
            // did:webvh v1.0 § DID URL Path Resolution and § WHOIS Resolution explicitly
            // require invalidDid when the selected endpoint scheme is unsupported.
            if (!endpointValue.IsUri
                || !Uri.TryCreate(endpointValue.Uri, UriKind.Absolute, out var endpoint)
                || endpoint.Scheme is not ("http" or "https"))
            {
                return DidUrlDereferencingResult.Error("invalidDid");
            }

            string serviceUrl;
            try
            {
                // relativeRef is meaningful only with explicit ?service= selection. A conventional
                // DID URL path is itself the relative reference and must not accept a second one.
                serviceUrl = ConstructServiceUrl(endpointValue, externalUrl.Path, null,
                    externalUrl.Fragment);
            }
            catch (UriFormatException)
            {
                return DidUrlDereferencingResult.Error("invalidDidUrl");
            }

            if (!Uri.TryCreate(serviceUrl, UriKind.Absolute, out var resolved)
                || !HasSameAuthority(endpoint, resolved)
                || !IsWithinResolutionBase(endpoint, resolved))
            {
                return DidUrlDereferencingResult.Error("invalidDidUrl");
            }

            redirects.Add(resolved.AbsoluteUri);
        }

        return DidUrlDereferencingResult.ServiceEndpointRedirect(string.Join("\r\n", redirects));
    }

    private static bool ContainsControlCharacter(string value)
    {
        if (value.Any(character => char.IsControl(character)))
            return true;

        try
        {
            // One decode catches direct percent-encoded CR/LF without creating an unbounded
            // nested-decoding loop. The returned redirect is separately canonicalized through
            // Uri.AbsoluteUri, so encoded percent signs cannot become raw URI-list delimiters.
            return Uri.UnescapeDataString(value).Any(character => char.IsControl(character));
        }
        catch (UriFormatException)
        {
            return true;
        }
    }

    private static bool HasSameAuthority(Uri expected, Uri actual) =>
        string.Equals(expected.Scheme, actual.Scheme, StringComparison.OrdinalIgnoreCase)
        && string.Equals(expected.IdnHost, actual.IdnHost, StringComparison.OrdinalIgnoreCase)
        && expected.Port == actual.Port
        && string.Equals(expected.UserInfo, actual.UserInfo, StringComparison.Ordinal);

    private static bool IsWithinResolutionBase(Uri endpoint, Uri resolved)
    {
        var endpointPath = endpoint.AbsolutePath;
        var basePath = endpointPath.EndsWith('/')
            ? endpointPath
            : endpointPath[..(endpointPath.LastIndexOf('/') + 1)];
        return resolved.AbsolutePath.StartsWith(basePath, StringComparison.Ordinal);
    }

    private static DidUrlDereferencingResult BuildServiceResult(
        Service service, DidDocument doc, DidUrl parsed,
        Dictionary<string, string> queryParams, string accept)
    {
        // When Accept is text/uri-list, return a redirect URL
        if (accept == "text/uri-list")
        {
            var path = parsed.Path;
            var relativeRef = queryParams.GetValueOrDefault(RelativeRefParameter);
            var fragment = parsed.Fragment;

            if (service.ServiceEndpoint.IsUri)
            {
                var serviceUrl = ConstructServiceUrl(
                    service.ServiceEndpoint, path, relativeRef, fragment);
                return DidUrlDereferencingResult.ServiceEndpointRedirect(serviceUrl);
            }

            if (service.ServiceEndpoint.IsSet)
            {
                var uris = service.ServiceEndpoint.Set!
                    .Where(ep => ep.IsUri)
                    .Select(ep => ConstructServiceUrl(ep, path, relativeRef, fragment))
                    .ToList();
                if (uris.Count == 0)
                    return DidUrlDereferencingResult.Error("notFound");
                return DidUrlDereferencingResult.ServiceEndpointRedirect(
                    string.Join("\r\n", uris));
            }

            // Map or other non-URI endpoint can't produce a URI list
            return DidUrlDereferencingResult.Error("notFound");
        }

        // Only DID document content types are valid for non-redirect results
        if (!IsDidDocumentContentType(accept))
            return DidUrlDereferencingResult.Error("representationNotSupported");

        // Return a DID Document containing the selected service
        var filteredDoc = new DidDocument { Id = doc.Id, Service = [service] };
        return DidUrlDereferencingResult.Success(filteredDoc, accept);
    }

    private static Dictionary<string, string> ParseQueryString(string? query, out HashSet<string> duplicateNames)
    {
        duplicateNames = new(StringComparer.Ordinal);
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (string.IsNullOrEmpty(query))
            return result;

        foreach (var pair in query.Split('&'))
        {
            var parts = pair.Split('=', 2);
            var name = HttpUtility.UrlDecode(parts[0]);
            var value = parts.Length == 2 ? HttpUtility.UrlDecode(parts[1]) : string.Empty;
            if (!result.TryAdd(name, value))
            {
                duplicateNames.Add(name);
                result[name] = value;
            }
        }
        return result;
    }

    private static Service? FindServiceById(DidDocument doc, string serviceId)
    {
        if (doc.Service is null) return null;

        // The service parameter names a service by its fragment ("agent" selects "#agent"), so a
        // plain value is never resolved as a path reference; "#agent" and an absolute DID URL are
        // ids as written. Ids compare in the shared normalized form (issue #145).
        var target = serviceId.StartsWith('#') || serviceId.Contains(':')
            ? DidParser.ComparableId(serviceId, doc.Id.Value)
            : "#" + serviceId;

        return doc.Service.FirstOrDefault(s => DidParser.ComparableId(s.Id, doc.Id.Value) == target);
    }

    private static bool IsDidDocumentContentType(string accept)
        => accept is DidContentTypes.JsonLd or DidContentTypes.Json;

    private static IReadOnlyList<Service> FindServicesByType(DidDocument doc, string serviceType)
    {
        if (doc.Service is null) return [];
        return doc.Service.Where(s => s.Type == serviceType).ToList();
    }

    // target is the requested resource in ComparableId form ("#x", "/k#x"), built once: every id
    // below is compared against it (issue #145).
    private static object? FindByFragment(DidDocument doc, string target,
        string? verificationRelationship = null)
    {
        // When verificationRelationship is specified, only search that relationship
        if (verificationRelationship is not null)
        {
            var entries = doc.GetRelationshipEntries(verificationRelationship);
            if (entries is null) return null;

            // Check for embedded VM in the specified relationship
            var embedded = FindEmbeddedVmByFragment(entries, doc.Id.Value, target);
            if (embedded is not null) return embedded;

            // A referenced VM counts only if the relationship references it (same DID, same fragment)
            var vm = doc.VerificationMethod is null ? null
                : FindVmByFragment(doc.VerificationMethod, doc.Id.Value, target);
            if (vm is not null && entries.Any(entry => entry.IsReference && IsSameId(entry.Reference!, doc.Id.Value, target)))
                return vm;

            return null;
        }

        // Search top-level verification methods
        if (doc.VerificationMethod is not null)
        {
            var vm = FindVmByFragment(doc.VerificationMethod, doc.Id.Value, target);
            if (vm is not null) return vm;
        }

        // Search embedded verification methods in all relationship arrays
        var embeddedVm = FindEmbeddedVmByFragment(doc.Authentication, doc.Id.Value, target)
            ?? FindEmbeddedVmByFragment(doc.AssertionMethod, doc.Id.Value, target)
            ?? FindEmbeddedVmByFragment(doc.KeyAgreement, doc.Id.Value, target)
            ?? FindEmbeddedVmByFragment(doc.CapabilityInvocation, doc.Id.Value, target)
            ?? FindEmbeddedVmByFragment(doc.CapabilityDelegation, doc.Id.Value, target);
        if (embeddedVm is not null) return embeddedVm;

        // Search services
        if (doc.Service is not null)
        {
            var svc = doc.Service.FirstOrDefault(s => IsSameId(s.Id, doc.Id.Value, target));
            if (svc is not null) return svc;
        }

        return null;
    }

    // "#x", the bare shorthand "x" and "<did>#x" name the same resource; an id that belongs to
    // another DID does not, even when its fragment matches (issue #145). One normalization with
    // the ?service= lookup and duplicate-id detection. target is the requested resource's form.
    private static bool IsSameId(string id, string? documentDid, string target)
        => DidParser.ComparableId(id, documentDid) == target;

    private static VerificationMethod? FindVmByFragment(
        IReadOnlyList<VerificationMethod> methods, string? documentDid, string target)
    {
        return methods.FirstOrDefault(v => IsSameId(v.Id, documentDid, target));
    }

    private static VerificationMethod? FindEmbeddedVmByFragment(
        IReadOnlyList<VerificationRelationshipEntry>? entries, string? documentDid, string target)
    {
        if (entries is null) return null;
        foreach (var entry in entries)
        {
            if (!entry.IsReference && entry.EmbeddedMethod is not null)
            {
                if (IsSameId(entry.EmbeddedMethod.Id, documentDid, target)) return entry.EmbeddedMethod;
            }
        }
        return null;
    }

    /// <summary>
    /// Construct a service endpoint URL using RFC 3986 reference resolution.
    /// If the service endpoint URI already contains a fragment, the DID URL
    /// fragment is not appended (the endpoint's own fragment takes precedence).
    /// </summary>
    private static string ConstructServiceUrl(
        ServiceEndpointValue endpoint, string? path, string? relativeRef, string? fragment)
    {
        var baseUri = new Uri(endpoint.Uri!);

        // Build the relative reference from path, relativeRef, and fragment
        var relative = string.Empty;
        if (path is not null)
            relative += path;
        if (relativeRef is not null)
            relative += relativeRef;

        // Use System.Uri for RFC 3986 reference resolution, then apply fragment precedence as a
        // distinct component. Concatenating fragments lets an encoded '#' inside relativeRef win.
        var resolved = string.IsNullOrEmpty(relative)
            ? baseUri
            : new Uri(baseUri, relative);
        var effectiveFragment = !string.IsNullOrEmpty(baseUri.Fragment)
            ? baseUri.Fragment[1..]
            : fragment;
        if (effectiveFragment is null)
            return resolved.ToString();

        var builder = new UriBuilder(resolved) { Fragment = effectiveFragment };
        return builder.Uri.ToString();
    }
}
