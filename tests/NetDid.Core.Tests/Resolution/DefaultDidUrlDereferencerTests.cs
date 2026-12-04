using System.Text.Json;
using AwesomeAssertions;
using NSubstitute;
using NetDid.Core.Model;
using NetDid.Core.Resolution;

namespace NetDid.Core.Tests.Resolution;

public class DefaultDidUrlDereferencerTests
{
    private readonly IDidResolver _resolver;
    private readonly DefaultDidUrlDereferencer _dereferencer;

    public DefaultDidUrlDereferencerTests()
    {
        _resolver = Substitute.For<IDidResolver>();
        _dereferencer = new DefaultDidUrlDereferencer(_resolver);
    }

    private DidDocument CreateDocWithVmAndService()
    {
        return new DidDocument
        {
            Id = new Did("did:example:123"),
            VerificationMethod = new List<VerificationMethod>
            {
                new()
                {
                    Id = "did:example:123#key-1",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6Mk..."
                }
            },
            Service = new List<Service>
            {
                new()
                {
                    Id = "did:example:123#linked-domain",
                    Type = "LinkedDomains",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com")
                }
            }
        };
    }

    private void SetupResolverSuccess(DidDocument doc)
    {
        _resolver.ResolveAsync(Arg.Any<string>(), Arg.Any<DidResolutionOptions?>(), Arg.Any<CancellationToken>())
            .Returns(new DidResolutionResult
            {
                DidDocument = doc,
                ResolutionMetadata = new DidResolutionMetadata { ContentType = DidContentTypes.JsonLd }
            });
    }

    private void SetupResolverNotFound()
    {
        _resolver.ResolveAsync(Arg.Any<string>(), Arg.Any<DidResolutionOptions?>(), Arg.Any<CancellationToken>())
            .Returns(DidResolutionResult.NotFound("did:example:123"));
    }

    [Fact]
    public async Task DereferenceAsync_InvalidDidUrl_ReturnsError()
    {
        var result = await _dereferencer.DereferenceAsync("not-a-did-url");

        result.DereferencingMetadata.Error.Should().Be("invalidDidUrl");
    }

    [Fact]
    public async Task DereferenceAsync_Fragment_ReturnsVerificationMethod()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123#key-1");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().NotBeNull();
        result.ContentStream.Should().BeOfType<VerificationMethod>();
        ((VerificationMethod)result.ContentStream!).Id.Should().Be("did:example:123#key-1");
    }

    [Fact]
    public async Task DereferenceAsync_Fragment_ServiceMatch_ReturnsService()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123#linked-domain");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<Service>();
    }

    // Review round 2, adversarial pass (B1): the ?service= value names a service by its fragment
    // ("agent" selects "#agent"), so it is never resolved as a path reference. Routing it
    // through RFC 3986 resolution turned "agent/v1" into "/agent/v1" and lost "#agent/v1".
    [Theory]
    [InlineData("?service=agent/v1", "#agent/v1")]
    [InlineData("?service=agent%2Fv1", "#agent/v1")]
    [InlineData("?service=q%3Fx", "#q?x")]
    [InlineData("?service=files", "#files")]
    public async Task Issue145_DereferenceAsync_ServiceQuery_SelectsByFragment(string query, string expectedId)
    {
        SetupResolverSuccess(new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service { Id = "#agent/v1", Type = "A", ServiceEndpoint = ServiceEndpointValue.FromUri("https://a.example") },
                new Service { Id = "#q?x", Type = "Q", ServiceEndpoint = ServiceEndpointValue.FromUri("https://q.example") },
                new Service { Id = "/files", Type = "P", ServiceEndpoint = ServiceEndpointValue.FromUri("https://p.example") },
                new Service { Id = "#files", Type = "F", ServiceEndpoint = ServiceEndpointValue.FromUri("https://f.example") }
            ]
        });

        var result = await _dereferencer.DereferenceAsync("did:example:123" + query,
            new DidUrlDereferencingOptions { Accept = DidContentTypes.JsonLd });

        result.DereferencingMetadata.Error.Should().BeNull();
        ((DidDocument)result.ContentStream!).Service!.Single().Id.Should().Be(expectedId);
    }

    // Review round 2, adversarial pass (B2): a DID URL with a path and a fragment names the
    // resource "<did>/path#fragment". The fragment step ignored the path, so "<did>/k#x" returned
    // the method "#x" (another key, in another relationship) and "<did>/other#x" returned it too.
    [Theory]
    [InlineData("did:example:123/k#x", null, "/k#x")]
    [InlineData("did:example:123/k#x", "assertionMethod", "/k#x")]
    [InlineData("did:example:123/a/../k#x", null, "/k#x")]
    [InlineData("did:example:123#x", null, "#x")]
    [InlineData("did:example:123/other#x", null, null)]
    [InlineData("did:example:123/k#x", "authentication", null)]
    public async Task Issue145_DereferenceAsync_PathAndFragment_NamesThatResource(
        string didUrl, string? relationship, string? expectedId)
    {
        SetupResolverSuccess(new DidDocument
        {
            Id = new Did("did:example:123"),
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "#x", Type = "Multikey", Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
                },
                new VerificationMethod
                {
                    Id = "/k#x", Type = "Multikey", Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG"
                }
            ],
            Authentication = [VerificationRelationshipEntry.FromReference("#x")],
            AssertionMethod = [VerificationRelationshipEntry.FromReference("/k#x")]
        });

        var result = await _dereferencer.DereferenceAsync(didUrl,
            new DidUrlDereferencingOptions { VerificationRelationship = relationship });

        if (expectedId is null)
            result.DereferencingMetadata.Error.Should().Be("notFound");
        else
            ((VerificationMethod)result.ContentStream!).Id.Should().Be(expectedId);
    }

    // Issue #145 (adversarial pass on the final pass, F2): every id comparison rebuilt
    // "{did}#x", so one dereference cost services × DID length. A did:peer DID embeds its whole
    // document, so a hostile one made that 14 GB. The cost must follow the ids, not the DID.
    [Theory]
    [InlineData("#s1999")]
    [InlineData("?service=s1999")]
    public async Task Issue145_DereferenceAsync_IdComparison_IsLinearInTheDocument(string suffix)
    {
        var did = "did:example:" + new string('a', 200_000);
        SetupResolverSuccess(new DidDocument
        {
            Id = new Did(did),
            Service = Enumerable.Range(0, 2_000).Select(i => new Service
            {
                Id = $"#s{i}", Type = "T", ServiceEndpoint = ServiceEndpointValue.FromUri($"https://a.example/{i}")
            }).ToList()
        });

        var before = GC.GetAllocatedBytesForCurrentThread();
        var result = await _dereferencer.DereferenceAsync(did + suffix);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        result.DereferencingMetadata.Error.Should().BeNull();
        allocated.Should().BeLessThan(64L * 1024 * 1024, "the pre-fix cost was about 1.6 GB");
    }

    // Issue #145 (final pass F4): fragment lookup matched by fragment only, so a service or
    // verification method of ANOTHER DID that shares the fragment could be returned.
    [Fact]
    public async Task Issue145_DereferenceAsync_Fragment_IgnoresIdsOfOtherDids()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "did:example:other#k", Type = "Multikey", Controller = new Did("did:example:other"),
                    PublicKeyMultibase = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
                },
                new VerificationMethod
                {
                    Id = "#k", Type = "Multikey", Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
                }
            ],
            Service =
            [
                new Service { Id = "did:example:other#x", Type = "Evil", ServiceEndpoint = ServiceEndpointValue.FromUri("https://evil.example") },
                new Service { Id = "#x", Type = "Good", ServiceEndpoint = ServiceEndpointValue.FromUri("https://good.example") }
            ]
        };
        SetupResolverSuccess(doc);

        var service = await _dereferencer.DereferenceAsync("did:example:123#x");
        var method = await _dereferencer.DereferenceAsync("did:example:123#k");

        ((Service)service.ContentStream!).Type.Should().Be("Good");
        ((VerificationMethod)method.ContentStream!).Id.Should().Be("#k");
    }

    [Fact]
    public async Task DereferenceAsync_Fragment_NotFound_ReturnsError()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123#nonexistent");

        result.DereferencingMetadata.Error.Should().Be("notFound");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_WithUriListAccept_ReturnsRedirect()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=linked-domain",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().Be("https://example.com/");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_DefaultAccept_ReturnsDidDocumentWithService()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123?service=linked-domain");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<DidDocument>();
        var filtered = (DidDocument)result.ContentStream!;
        filtered.Id.Value.Should().Be("did:example:123");
        filtered.Service.Should().HaveCount(1);
        filtered.Service![0].Type.Should().Be("LinkedDomains");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_WithRelativeRef_ConstructsUrl()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=linked-domain&relativeRef=/path/to/resource",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.ContentStream.Should().Be("https://example.com/path/to/resource");
    }

    [Fact]
    public async Task Issue136_ServiceQuery_EndpointFragmentPrecedenceAppliesAcrossDidMethods()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri(
                        "https://example.com/base/#endpoint-fragment")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=files&relativeRef=asset%23relative-fragment#did-fragment",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().Be(
            "https://example.com/base/asset#endpoint-fragment");
    }

    [Fact]
    public async Task Issue136_ServiceTypeQuery_EncodedFragmentCannotOverrideEndpointFragment()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri(
                        "https://example.com/base/#endpoint-fragment")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?serviceType=relativeRef&relativeRef=asset%23relative-fragment",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().Be(
            "https://example.com/base/asset#endpoint-fragment");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceTypeQuery_ReturnsDidDocumentWithMatchingService()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123?serviceType=LinkedDomains");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<DidDocument>();
        var filtered = (DidDocument)result.ContentStream!;
        filtered.Service.Should().HaveCount(1);
        filtered.Service![0].Type.Should().Be("LinkedDomains");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceTypeQuery_NotFound_ReturnsError()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123?serviceType=NonExistentType");

        result.DereferencingMetadata.Error.Should().Be("notFound");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_MapEndpoint_WhenUriListAccept_ReturnsError()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#map-svc",
                    Type = "MapService",
                    ServiceEndpoint = ServiceEndpointValue.FromMap(
                        new Dictionary<string, JsonElement> { ["origin"] = JsonSerializer.SerializeToElement("https://example.com") })
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=map-svc",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.Error.Should().Be("notFound");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_MapEndpoint_DefaultAccept_ReturnsDidDocumentWithService()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#map-svc",
                    Type = "MapService",
                    ServiceEndpoint = ServiceEndpointValue.FromMap(
                        new Dictionary<string, JsonElement> { ["origin"] = JsonSerializer.SerializeToElement("https://example.com") })
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123?service=map-svc");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<DidDocument>();
        var filtered = (DidDocument)result.ContentStream!;
        filtered.Service.Should().HaveCount(1);
        filtered.Service![0].Type.Should().Be("MapService");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_RelativeRef_UsesRfc3986()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#svc",
                    Type = "TestService",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/base/path/")
                }
            ]
        };
        SetupResolverSuccess(doc);

        // RFC 3986: "../resource" relative to "https://example.com/base/path/" resolves to "https://example.com/base/resource"
        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=svc&relativeRef=../resource",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().Be("https://example.com/base/resource");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_NotFound_ReturnsError()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123?service=nonexistent");

        result.DereferencingMetadata.Error.Should().Be("notFound");
    }

    [Fact]
    public async Task DereferenceAsync_ResolutionFails_ReturnsError()
    {
        SetupResolverNotFound();

        var result = await _dereferencer.DereferenceAsync("did:example:123#key-1");

        result.DereferencingMetadata.Error.Should().Be("notFound");
    }

    [Fact]
    public async Task DereferenceAsync_BareDid_ReturnsFullDocument()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<DidDocument>();
    }

    [Fact]
    public async Task DereferenceAsync_Path_WithoutServiceQuery_ReturnsNotFound()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123/some/path");

        result.DereferencingMetadata.Error.Should().Be("notFound");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_FullIdMatch_ReturnsService()
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        // Match by full service ID instead of just fragment
        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=did:example:123%23linked-domain",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().BeOfType<string>();
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_SetEndpoint_UriListAccept_ReturnsAllUris()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#multi-svc",
                    Type = "MultiEndpoint",
                    ServiceEndpoint = ServiceEndpointValue.FromSet([
                        ServiceEndpointValue.FromUri("https://a.example.com"),
                        ServiceEndpointValue.FromUri("https://b.example.com")
                    ])
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=multi-svc",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        var uriList = (string)result.ContentStream!;
        uriList.Should().Contain("https://a.example.com/");
        uriList.Should().Contain("https://b.example.com/");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_SetEndpoint_DefaultAccept_ReturnsDidDocument()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#multi-svc",
                    Type = "MultiEndpoint",
                    ServiceEndpoint = ServiceEndpointValue.FromSet([
                        ServiceEndpointValue.FromUri("https://a.example.com"),
                        ServiceEndpointValue.FromUri("https://b.example.com")
                    ])
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123?service=multi-svc");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<DidDocument>();
        var filtered = (DidDocument)result.ContentStream!;
        filtered.Service.Should().HaveCount(1);
        filtered.Service![0].Type.Should().Be("MultiEndpoint");
    }

    [Fact]
    public async Task DereferenceAsync_Fragment_WithVerificationRelationship_FiltersCorrectly()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "did:example:123#key-auth",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6MkAuth"
                },
                new VerificationMethod
                {
                    Id = "did:example:123#key-agree",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6MkAgree"
                }
            ],
            Authentication = [VerificationRelationshipEntry.FromReference("did:example:123#key-auth")],
            KeyAgreement = [VerificationRelationshipEntry.FromReference("did:example:123#key-agree")]
        };
        SetupResolverSuccess(doc);

        // With verificationRelationship=authentication, key-auth should be found
        var result = await _dereferencer.DereferenceAsync(
            "did:example:123#key-auth",
            new DidUrlDereferencingOptions { VerificationRelationship = "authentication" });

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<VerificationMethod>();
        ((VerificationMethod)result.ContentStream!).Id.Should().Be("did:example:123#key-auth");
    }

    [Fact]
    public async Task DereferenceAsync_Fragment_WrongRelationship_ReturnsNotFound()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            VerificationMethod =
            [
                new VerificationMethod
                {
                    Id = "did:example:123#key-auth",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6MkAuth"
                }
            ],
            Authentication = [VerificationRelationshipEntry.FromReference("did:example:123#key-auth")]
        };
        SetupResolverSuccess(doc);

        // key-auth is in authentication, not keyAgreement — should not be found
        var result = await _dereferencer.DereferenceAsync(
            "did:example:123#key-auth",
            new DidUrlDereferencingOptions { VerificationRelationship = "keyAgreement" });

        result.DereferencingMetadata.Error.Should().Be("notFound");
    }

    // --- Unsupported Accept returns representationNotSupported ---

    [Theory]
    [InlineData("text/plain")]
    [InlineData("application/xml")]
    [InlineData("text/html")]
    public async Task DereferenceAsync_ServiceQuery_UnsupportedAccept_ReturnsRepresentationNotSupported(string accept)
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=linked-domain",
            new DidUrlDereferencingOptions { Accept = accept });

        result.DereferencingMetadata.Error.Should().Be("representationNotSupported");
    }

    [Theory]
    [InlineData("text/plain")]
    [InlineData("application/xml")]
    public async Task DereferenceAsync_ServiceTypeQuery_UnsupportedAccept_ReturnsRepresentationNotSupported(string accept)
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?serviceType=LinkedDomains",
            new DidUrlDereferencingOptions { Accept = accept });

        result.DereferencingMetadata.Error.Should().Be("representationNotSupported");
    }

    [Theory]
    [InlineData(DidContentTypes.JsonLd)]
    [InlineData(DidContentTypes.Json)]
    public async Task DereferenceAsync_ServiceQuery_DidDocumentAccept_Succeeds(string accept)
    {
        var doc = CreateDocWithVmAndService();
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=linked-domain",
            new DidUrlDereferencingOptions { Accept = accept });

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<DidDocument>();
    }

    // --- Service ID normalization (relative ↔ absolute) ---

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_RelativeServiceId_MatchesAbsoluteQuery()
    {
        // Service has relative ID "#svc", query uses absolute "did:example:123#svc"
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "#svc",
                    Type = "TestService",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=did:example:123%23svc",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().BeOfType<string>();
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_AbsoluteServiceId_MatchesRelativeQuery()
    {
        // Service has absolute ID, query uses fragment-only "svc"
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#svc",
                    Type = "TestService",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=svc",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().BeOfType<string>();
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_RelativeHashId_MatchesRelativeQuery()
    {
        // Service has relative ID "#svc", query uses fragment-only "svc"
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "#svc",
                    Type = "TestService",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=svc",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().BeOfType<string>();
    }

    // --- serviceType + text/uri-list returns ALL matching services ---

    [Fact]
    public async Task DereferenceAsync_ServiceTypeQuery_UriList_ReturnsAllMatchingServiceUrls()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#svc-1",
                    Type = "LinkedDomains",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://one.example.com")
                },
                new Service
                {
                    Id = "did:example:123#svc-2",
                    Type = "LinkedDomains",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://two.example.com")
                },
                new Service
                {
                    Id = "did:example:123#other",
                    Type = "OtherType",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://other.example.com")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?serviceType=LinkedDomains",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        var uriList = (string)result.ContentStream!;
        uriList.Should().Contain("https://one.example.com/");
        uriList.Should().Contain("https://two.example.com/");
        uriList.Should().NotContain("https://other.example.com/");
    }

    // --- Fragment guard: endpoint URI with existing fragment ---

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_EndpointWithFragment_DoesNotAppendDidFragment()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#svc",
                    Type = "TestService",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/page#section")
                }
            ]
        };
        SetupResolverSuccess(doc);

        // DID URL has fragment "extra", but endpoint already has "#section"
        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=svc#extra",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        var url = (string)result.ContentStream!;
        // The endpoint's own fragment should be preserved, not replaced
        url.Should().Contain("#section");
        url.Should().NotContain("#extra");
    }

    [Fact]
    public async Task DereferenceAsync_ServiceQuery_EndpointWithoutFragment_AppendsDidFragment()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "did:example:123#svc",
                    Type = "TestService",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/page")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            "did:example:123?service=svc#extra",
            new DidUrlDereferencingOptions { Accept = "text/uri-list" });

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        var url = (string)result.ContentStream!;
        url.Should().Contain("#extra");
    }

    // --- Embedded verification method dereferencing ---

    [Fact]
    public async Task DereferenceAsync_EmbeddedVm_InAuthentication_ReturnsVm()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Authentication =
            [
                VerificationRelationshipEntry.FromEmbedded(new VerificationMethod
                {
                    Id = "did:example:123#embedded-auth",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6Mkexample"
                })
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123#embedded-auth");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<VerificationMethod>();
        ((VerificationMethod)result.ContentStream!).Id.Should().Be("did:example:123#embedded-auth");
    }

    [Fact]
    public async Task DereferenceAsync_EmbeddedVm_InKeyAgreement_ReturnsVm()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            KeyAgreement =
            [
                VerificationRelationshipEntry.FromEmbedded(new VerificationMethod
                {
                    Id = "did:example:123#embedded-agree",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6LSexample"
                })
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123#embedded-agree");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<VerificationMethod>();
    }

    [Fact]
    public async Task DereferenceAsync_EmbeddedVm_InAssertionMethod_ReturnsVm()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            AssertionMethod =
            [
                VerificationRelationshipEntry.FromEmbedded(new VerificationMethod
                {
                    Id = "did:example:123#embedded-assert",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6Mkexample"
                })
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123#embedded-assert");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<VerificationMethod>();
    }

    [Fact]
    public async Task DereferenceAsync_EmbeddedVm_InCapabilityInvocation_ReturnsVm()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            CapabilityInvocation =
            [
                VerificationRelationshipEntry.FromEmbedded(new VerificationMethod
                {
                    Id = "did:example:123#embedded-invoke",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6Mkexample"
                })
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123#embedded-invoke");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<VerificationMethod>();
    }

    [Fact]
    public async Task DereferenceAsync_EmbeddedVm_InCapabilityDelegation_ReturnsVm()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            CapabilityDelegation =
            [
                VerificationRelationshipEntry.FromEmbedded(new VerificationMethod
                {
                    Id = "did:example:123#embedded-delegate",
                    Type = "Multikey",
                    Controller = new Did("did:example:123"),
                    PublicKeyMultibase = "z6Mkexample"
                })
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123#embedded-delegate");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().BeOfType<VerificationMethod>();
    }

    // --- Issue #136: conventional path and whois service dispatch ---

    private const string Issue136Did = "did:webvh:QmTest:example.com";

    [Fact]
    public async Task Issue136_DereferenceAsync_Path_UsesFilesServiceAndAppendsToDeploymentBase()
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/deployment/")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(
            $"{Issue136Did}/assets/logo.svg");

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().Be("https://example.com/deployment/assets/logo.svg");
    }

    [Fact]
    public async Task Issue136_DereferenceAsync_Whois_UsesWhoisEndpointWithoutAppendingPath()
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/files/")
                },
                new Service
                {
                    Id = $"{Issue136Did}#whois",
                    Type = "LinkedVerifiablePresentation",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://trust.example/profile.vp")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync($"{Issue136Did}/whois#credential");

        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().Be("https://trust.example/profile.vp#credential");
    }

    [Theory]
    [InlineData("did:webvh:QmTest:example.com/whois?x=1",
        "https://trust.example/profile.vp")]
    [InlineData("did:webvh:QmTest:example.com/whois/",
        "https://example.com/files/whois/")]
    public async Task Issue136_DereferenceAsync_OnlyExactWhoisPathUsesWhoisService(
        string didUrl, string expected)
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/files/")
                },
                new Service
                {
                    Id = "#whois",
                    Type = "LinkedVerifiablePresentation",
                    ServiceEndpoint = ServiceEndpointValue.FromUri(
                        "https://trust.example/profile.vp")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(didUrl);

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().Be(expected);
    }

    [Fact]
    public async Task Issue136_DereferenceAsync_Path_UriSetReturnsAllConstructedUrls()
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromSet(
                    [
                        ServiceEndpointValue.FromUri("https://one.example/base/"),
                        ServiceEndpointValue.FromUri("https://two.example/mirror/")
                    ])
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync($"{Issue136Did}/asset.json");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.DereferencingMetadata.ContentType.Should().Be("text/uri-list");
        result.ContentStream.Should().Be(
            "https://one.example/base/asset.json\r\n" +
            "https://two.example/mirror/asset.json");
    }

    [Fact]
    public async Task Issue136_DereferenceAsync_Path_CallerClearingItsListCannotEmptyTheSet()
    {
        // This test used to clear the caller's list after FromSet and expect the then-empty set to
        // fail closed. Since issue #145, FromSet copies its entries once, so the emptied state cannot
        // be built at all: clearing the caller's list leaves the validated endpoint unchanged.
        var callerOwnedSet = new List<ServiceEndpointValue>
        {
            ServiceEndpointValue.FromUri("https://example.com/base/")
        };
        var endpoint = ServiceEndpointValue.FromSet(callerOwnedSet);
        callerOwnedSet.Clear();
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = endpoint
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync($"{Issue136Did}/asset.json");

        endpoint.Set.Should().HaveCount(1);
        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().Be("https://example.com/base/asset.json");
    }

    [Fact]
    public async Task Issue136_DereferenceAsync_Path_WithUnsupportedScheme_ReturnsSpecMandatedInvalidDid()
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("ftp://example.com/files/")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync($"{Issue136Did}/archive.zip");

        result.DereferencingMetadata.Error.Should().Be("invalidDid");
        result.ContentStream.Should().BeNull();
    }

    [Fact]
    public async Task Issue136_DereferenceAsync_NonWebVhFilesService_DoesNotGainPathSemantics()
    {
        var doc = new DidDocument
        {
            Id = new Did("did:example:123"),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/files/")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync("did:example:123/archive.zip");

        result.DereferencingMetadata.Error.Should().Be("notFound");
        result.ContentStream.Should().BeNull();
    }

    [Theory]
    [InlineData("did:webvh:QmTest:example.com/assets/logo.svg?relativeRef=%2F%2F169.254.169.254/latest",
        "https://example.com/deployment/assets/logo.svg")]
    [InlineData("did:webvh:QmTest:example.com/whois?relativeRef=%2F%2F169.254.169.254/latest",
        "https://example.com/profile.vp")]
    public async Task Issue136_DereferenceAsync_ConventionalPath_IgnoresRelativeRefQuery(
        string didUrl, string expected)
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/deployment/")
                },
                new Service
                {
                    Id = "#whois",
                    Type = "LinkedVerifiablePresentation",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/profile.vp")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(didUrl);

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().Be(expected);
    }

    [Theory]
    [InlineData("did:webvh:QmTest:example.com///169.254.169.254/latest")]
    [InlineData("did:webvh:QmTest:example.com/https://169.254.169.254/latest")]
    [InlineData("did:webvh:QmTest:example.com/https://example.com/admin")]
    public async Task Issue136_DereferenceAsync_SchemeLookingPathRemainsAtFilesServiceAuthority(
        string didUrl)
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/deployment/")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(didUrl);

        result.DereferencingMetadata.Error.Should().BeNull();
        var redirect = new Uri((string)result.ContentStream!);
        redirect.Host.Should().Be("example.com");
        redirect.AbsolutePath.Should().StartWith("/deployment/");
    }

    [Theory]
    [InlineData("did:webvh:QmTest:example.com/docs/a%2Fb", "https://example.com/deployment/docs/a%2Fb")]
    public async Task Issue136_DereferenceAsync_PathRetainsRfc3986ReferenceSemantics(
        string didUrl, string expected)
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/deployment/")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(didUrl);

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().Be(expected);
    }

    [Theory]
    [InlineData("did:webvh:QmTest:example.com/../admin")]
    [InlineData("did:webvh:QmTest:example.com/%2e%2e/admin")]
    public async Task Issue136_DereferenceAsync_PathCannotEscapeFilesServiceBase(string didUrl)
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/deployment/")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(didUrl);

        result.DereferencingMetadata.Error.Should().Be("invalidDidUrl");
        result.ContentStream.Should().BeNull();
    }

    [Fact]
    public async Task Issue136_DereferenceAsync_Path_PreservesEndpointFragmentPrecedence()
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri(
                        "https://example.com/deployment/#endpoint-section")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync($"{Issue136Did}/asset#did-section");

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().Be(
            "https://example.com/deployment/asset#endpoint-section");
    }

    [Theory]
    [InlineData("did:webvh:QmTest:example.com/file\r\nhttps://evil.example/second")]
    [InlineData("did:webvh:QmTest:example.com/file%0d%0ahttps://evil.example/second")]
    public async Task Issue136_DereferenceAsync_PathRejectsUriListControlCharacterInjection(
        string didUrl)
    {
        var doc = new DidDocument
        {
            Id = new Did(Issue136Did),
            Service =
            [
                new Service
                {
                    Id = "#files",
                    Type = "relativeRef",
                    ServiceEndpoint = ServiceEndpointValue.FromUri("https://example.com/deployment/")
                }
            ]
        };
        SetupResolverSuccess(doc);

        var result = await _dereferencer.DereferenceAsync(didUrl);

        result.DereferencingMetadata.Error.Should().Be("invalidDidUrl");
        result.ContentStream.Should().BeNull();
    }

    #region Issue #159 — version selectors

    [Theory]
    [InlineData("versionNumber")]
    [InlineData("versionNumber=")]
    [InlineData("versionNumber=0")]
    [InlineData("versionNumber=-1")]
    [InlineData("versionNumber=%2B1")]
    [InlineData("versionNumber=1%00")]
    [InlineData("versionNumber=1.0")]
    [InlineData("versionNumber=2147483648")]
    [InlineData("versionNumber=1&versionNumber=1")]
    [InlineData("versionNumber=1&version%4Eumber=2")]
    [InlineData("versionNumber=1&versionId=")]
    [InlineData("versionNumber=1&versionTime=2000-01-01T00:00:00Z")]
    [InlineData("versionId=first&versionId=second")]
    [InlineData("versionId=first&vers%69onId=")]
    [InlineData("versionTime=&versionTime=2000-01-01T00:00:00Z")]
    [InlineData("versionId=first&versionTime=1999-01-01T00:00:00Z")]
    [InlineData("versionTime=1999-01-01T00:00:00Z&versionId")]
    public async Task Issue159_Dereference_RejectsInvalidVersionOptionsBeforeResolve(string query)
    {
        const string did = "did:example:123";
        _resolver.SupportsVersionNumber(did).Returns(true);

        var result = await _dereferencer.DereferenceAsync($"{did}?{query}");

        result.DereferencingMetadata.Error.Should().Be("invalidOptions");
        await _resolver.DidNotReceiveWithAnyArgs().ResolveAsync(default!, default, default);
    }

    [Fact]
    public async Task Issue159_Dereference_RejectsUnsupportedOrdinalBeforeResolve()
    {
        const string did = "did:example:123";
        var resolver = new LegacyResolver();
        var dereferencer = new DefaultDidUrlDereferencer(resolver);

        var unsupported = await dereferencer.DereferenceAsync($"{did}?versionNumber=1");
        unsupported.DereferencingMetadata.Error.Should().Be("invalidOptions");
        resolver.ResolveCalls.Should().Be(0);

        var unversioned = await dereferencer.DereferenceAsync(did);
        unversioned.DereferencingMetadata.Error.Should().Be("notFound");
        resolver.ResolveCalls.Should().Be(1);
    }

    [Theory]
    [InlineData("versionNumber=01", 1)]
    [InlineData("version%4Eumber=2147483647", int.MaxValue)]
    public async Task Issue159_Dereference_ForwardsOrdinalToAnOptedInCustomResolver(string query, int ordinal)
    {
        const string did = "did:example:123";
        _resolver.SupportsVersionNumber(did).Returns(true);
        _resolver.ResolveAsync(did, Arg.Any<DidResolutionOptions>(), Arg.Any<CancellationToken>())
            .Returns(DidResolutionResult.NotFound(did));

        var result = await _dereferencer.DereferenceAsync($"{did}?{query}");

        result.DereferencingMetadata.Error.Should().Be("notFound");
        await _resolver.Received(1).ResolveAsync(did,
            Arg.Is<DidResolutionOptions>(options => options.VersionNumber == ordinal),
            Arg.Any<CancellationToken>());
    }

    [Theory]
    [InlineData("service=missing&service=linked-domain")]
    [InlineData("service=missing&%73ervice=linked-domain")]
    [InlineData("serviceType=Missing&serviceType=LinkedDomains")]
    [InlineData("serviceType=Missing&service%54ype=LinkedDomains")]
    [InlineData("service=linked-domain&relativeRef=first&relativeRef=second")]
    [InlineData("service=linked-domain&relativeRef=first&relative%52ef=second")]
    [InlineData("versionNumber=1&service=missing&service=linked-domain")]
    public async Task Issue159_Dereference_RejectsRepeatedServiceParametersBeforeResolve(string query)
    {
        const string did = "did:example:123";
        _resolver.SupportsVersionNumber(did).Returns(true);
        SetupResolverSuccess(CreateDocWithVmAndService());
        var options = new DidUrlDereferencingOptions { Accept = "text/uri-list" };

        var result = await _dereferencer.DereferenceAsync($"{did}?{query}", options);

        result.DereferencingMetadata.Error.Should().Be("invalidOptions");
        result.ContentStream.Should().BeNull();
        await _resolver.DidNotReceiveWithAnyArgs().ResolveAsync(default!, default, default);
        _resolver.DidNotReceiveWithAnyArgs().SupportsVersionNumber(default!);
    }

    [Fact]
    public async Task Issue159_Dereference_UnknownDuplicateKeepsValidOrdinalAndService()
    {
        const string did = "did:example:123";
        _resolver.SupportsVersionNumber(did).Returns(true);
        SetupResolverSuccess(CreateDocWithVmAndService());
        var options = new DidUrlDereferencingOptions { Accept = "text/uri-list" };

        var result = await _dereferencer.DereferenceAsync(
            $"{did}?versionNumber=1&service=linked-domain&extra=first&%65xtra=second", options);

        result.DereferencingMetadata.Error.Should().BeNull();
        result.ContentStream.Should().Be("https://example.com/");
        await _resolver.Received(1).ResolveAsync(did,
            Arg.Is<DidResolutionOptions>(resolution => resolution.VersionNumber == 1),
            Arg.Any<CancellationToken>());
    }

    private sealed class LegacyResolver : IDidResolver
    {
        public int ResolveCalls { get; private set; }
        public bool CanResolve(string did) => true;

        public Task<DidResolutionResult> ResolveAsync(
            string did, DidResolutionOptions? options = null, CancellationToken ct = default)
        {
            ResolveCalls++;
            return Task.FromResult(DidResolutionResult.NotFound(did));
        }
    }

    #endregion
}
