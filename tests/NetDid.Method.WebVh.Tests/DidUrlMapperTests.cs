using System.Text;
using AwesomeAssertions;
using NetCid;
using NetCrypto;
using NetDid.Core.Parsing;
using NetDid.Method.WebVh;

namespace NetDid.Method.WebVh.Tests;

public class DidUrlMapperTests
{
    private const string Scid = ScidGeneratorTests.KnownScid;
    private const string DidPrefix = $"did:webvh:{Scid}:";

    [Fact]
    public void MapToLogUrl_RootDid_MapsToWellKnown()
    {
        var url = DidUrlMapper.MapToLogUrl(DidPrefix + "example.com");
        url.Should().Be(new Uri("https://example.com/.well-known/did.jsonl"));
    }

    [Fact]
    public void MapToLogUrl_PathDid_MapsToPath()
    {
        var url = DidUrlMapper.MapToLogUrl(DidPrefix + "example.com:users:alice");
        url.Should().Be(new Uri("https://example.com/users/alice/did.jsonl"));
    }

    [Fact]
    public void MapToLogUrl_PortEncoded_DecodesPort()
    {
        var url = DidUrlMapper.MapToLogUrl(DidPrefix + "example.com%3A8443");
        url.Should().Be(new Uri("https://example.com:8443/.well-known/did.jsonl"));
    }

    [Fact]
    public void MapToWitnessUrl_RootDid_MapsToWellKnown()
    {
        var url = DidUrlMapper.MapToWitnessUrl(DidPrefix + "example.com");
        url.Should().Be(new Uri("https://example.com/.well-known/did-witness.json"));
    }

    [Fact]
    public void ExtractScid_ValidDid_ReturnsScid()
    {
        var scid = DidUrlMapper.ExtractScid(DidPrefix + "example.com");
        scid.Should().Be(Scid);
    }

    [Fact]
    public void ExtractDomain_ValidDid_ReturnsDomain()
    {
        var domain = DidUrlMapper.ExtractDomain(DidPrefix + "example.com");
        domain.Should().Be("example.com");
    }

    [Fact]
    public void ExtractPath_RootDid_ReturnsNull()
    {
        var path = DidUrlMapper.ExtractPath(DidPrefix + "example.com");
        path.Should().BeNull();
    }

    [Fact]
    public void ExtractPath_PathDid_ReturnsPath()
    {
        var path = DidUrlMapper.ExtractPath(DidPrefix + "example.com:users:alice");
        path.Should().Be("users/alice");
    }

    // --- Issue #49: hostile authority/path inputs ---

    [Theory]
    [InlineData(DidPrefix + "trusted.example%40evil.example", "@")]
    [InlineData(DidPrefix + "example.com%2Fattacker", "/")]
    [InlineData(DidPrefix + "example.com%5Cevil", "\\")]
    [InlineData(DidPrefix + "example.com%3Fquery", "?")]
    [InlineData(DidPrefix + "example.com%23frag", "#")]
    public void Issue49_MapToLogUrl_UnsafeDomainChar_Throws(string did, string _)
    {
        var act = () => DidUrlMapper.MapToLogUrl(did);
        act.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData(DidPrefix + "")]                     // empty domain
    [InlineData(DidPrefix + "example.com%3A99999")]  // port out of range
    [InlineData(DidPrefix + "example.com%3Aabc")]    // non-numeric port
    [InlineData(DidPrefix + "example.com%3A0")]      // port zero
    [InlineData(DidPrefix + "example.com%3A-1")]     // negative port
    [InlineData(DidPrefix + "%3A8443")]              // empty host with port
    public void Issue49_MapToLogUrl_InvalidHostOrPort_Throws(string did)
    {
        var act = () => DidUrlMapper.MapToLogUrl(did);
        act.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData(DidPrefix + "example.com:..:admin")]      // literal traversal
    [InlineData(DidPrefix + "example.com:%2E%2E:admin")]  // encoded ..
    [InlineData(DidPrefix + "example.com:.:admin")]       // literal "."
    [InlineData(DidPrefix + "example.com:%2E:admin")]     // encoded "."
    [InlineData(DidPrefix + "example.com:bad%2Fseg")]     // encoded slash in segment
    public void Issue49_MapToLogUrl_UnsafePathSegment_Throws(string did)
    {
        var act = () => DidUrlMapper.MapToLogUrl(did);
        act.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData(DidPrefix + "example.com%40evil")]
    [InlineData(DidPrefix + "example.com:..:admin")]
    public void Issue49_MapToWitnessUrl_UnsafeInput_Throws(string did)
    {
        var act = () => DidUrlMapper.MapToWitnessUrl(did);
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Issue49_MapToLogUrl_ValidEncodedPort_StillMaps()
    {
        // Regression: the spec's port-encoding path must continue to work.
        var url = DidUrlMapper.MapToLogUrl(DidPrefix + "example.com%3A8443");
        url.Should().Be(new Uri("https://example.com:8443/.well-known/did.jsonl"));
    }

    [Fact]
    public void Issue49_MapToLogUrl_ValidPath_StillMaps()
    {
        var url = DidUrlMapper.MapToLogUrl(DidPrefix + "example.com:users:alice");
        url.Should().Be(new Uri("https://example.com/users/alice/did.jsonl"));
    }

    [Fact]
    public async Task Create_LocalhostDomain_ThrowsBeforeProducingArtifacts()
    {
        var client = new RecordingWebVhHttpClient();
        var method = new DidWebVhMethod(client);
        var keyPair = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, new DefaultCryptoProvider());

        var act = () => method.CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "localhost",
            UpdateKey = signer
        });

        await act.Should().ThrowAsync<ArgumentException>();
        client.FetchCount.Should().Be(0);
    }

    [Fact]
    public async Task Issue139_Resolve_LocalhostDid_ReturnsInvalidDidWithoutCallingCustomClient()
    {
        var client = new RecordingWebVhHttpClient();
        var method = new DidWebVhMethod(client);

        var result = await method.ResolveAsync(DidPrefix + "localhost");

        result.DidDocument.Should().BeNull();
        result.ResolutionMetadata.Error.Should().Be("invalidDid");
        client.FetchCount.Should().Be(0);
    }

    [Theory]
    [InlineData(DidPrefix + "localhost")]
    [InlineData(DidPrefix + "sub.localhost")]
    [InlineData(DidPrefix + "0.0.0.0")]
    [InlineData(DidPrefix + "10.0.0.5")]
    [InlineData(DidPrefix + "127.0.0.1")]
    [InlineData(DidPrefix + "2130706433")]
    [InlineData(DidPrefix + "0177.0.0.1")]
    [InlineData(DidPrefix + "0x7f000001")]
    [InlineData(DidPrefix + "169.254.169.254")]
    [InlineData(DidPrefix + "172.16.0.1")]
    [InlineData(DidPrefix + "172.31.255.255")]
    [InlineData(DidPrefix + "192.168.1.10")]
    [InlineData(DidPrefix + "192.168.1.10%3A8443")]
    public void SecurityAdvisory_MapToLogUrl_NonPublicHost_Throws(string did)
    {
        var act = () => DidUrlMapper.MapToLogUrl(did);

        act.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData("sub.localhost。")]
    [InlineData("sub.localhost．")]
    [InlineData("sub.localhost｡")]
    [InlineData("１２７。０.０.１")]
    [InlineData("127。0.0.1")]
    public void Issue139_MapToLogUrl_RejectsEncodedInternationalizedNonDnsHosts(string host)
    {
        var did = DidPrefix + Uri.EscapeDataString(host);
        DidParser.IsValid(did).Should().BeTrue();

        var act = () => DidUrlMapper.MapToLogUrl(did);

        act.Should().Throw<ArgumentException>()
            .WithMessage("The did:webvh host must be a fully qualified DNS name.*");
    }

    [Fact]
    public void Issue139_GetSafeRejectionReason_DiscardsFrameworkExceptionText()
    {
        const string fallback = "The identifier could not be mapped to an HTTPS URL.";

        DidUrlMapper.GetSafeRejectionReason(new ArgumentException("Framework argument detail"))
            .Should().Be(fallback);
        DidUrlMapper.GetSafeRejectionReason(new UriFormatException("Framework URI detail"))
            .Should().Be(fallback);
    }

    [Fact]
    public void Issue139_MapToLogUrl_RejectsNonSha256MultihashOfSameEncodedLength()
    {
        var scid = Multibase.EncodeBase58Btc(Multihash.Encode(MultihashCode.Sha3_256, new byte[32]));
        scid.Should().HaveLength(46);

        var act = () => DidUrlMapper.MapToLogUrl($"did:webvh:{scid}:example.com");

        act.Should().Throw<ArgumentException>();
    }

    [Theory]
    [InlineData("example.com", "/.well-known/", "/")]
    [InlineData("example.com:documents:issuer", "/documents/issuer/", "/documents/issuer/")]
    [InlineData("caf%C3%A9.example:donn%c3%a9es", "/donn%C3%A9es/", "/donn%C3%A9es/")]
    public void Issue139_Mappers_ShareLocationValidation(string location, string logDirectory, string resourceDirectory)
    {
        var log = DidUrlMapper.MapToLogUrl(DidPrefix + location);
        var witness = DidUrlMapper.MapToWitnessUrl(DidPrefix + location);
        var resource = DidUrlMapper.MapToResourceBaseUrl(DidPrefix + location);

        log.AbsolutePath.Should().Be(logDirectory + "did.jsonl");
        witness.AbsolutePath.Should().Be(logDirectory + "did-witness.json");
        resource.AbsolutePath.Should().Be(resourceDirectory);
        witness.Authority.Should().Be(log.Authority);
        resource.Authority.Should().Be(log.Authority);
    }

    [Theory]
    [InlineData("did:example:" + Scid + ":example.com")]
    [InlineData(DidPrefix + "example.com:documents:")]
    [InlineData(DidPrefix + "example.com:documents%20")]
    [InlineData(DidPrefix + "example.com:documents%C3")]
    [InlineData(DidPrefix + "example.com:bad%xx")]
    public void Issue139_Mappers_RejectTheSameInvalidIdentifiers(string did)
    {
        var log = () => DidUrlMapper.MapToLogUrl(did);
        var witness = () => DidUrlMapper.MapToWitnessUrl(did);
        var resource = () => DidUrlMapper.MapToResourceBaseUrl(did);

        log.Should().Throw<ArgumentException>();
        witness.Should().Throw<ArgumentException>();
        resource.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Issue139_MapToLogUrl_ChecksDnsLimitsAfterIdna()
    {
        var maxLabel = new string('a', 63);
        var maxName = $"{maxLabel}.{maxLabel}.{maxLabel}.{new string('b', 61)}";
        var longLabel = maxLabel + "a.example";
        var longName = maxName + "b";
        var longIdnaLabel = string.Concat(Enumerable.Repeat("%C3%A9", 63)) + ".example";

        DidUrlMapper.MapToLogUrl(DidPrefix + maxName).Host.Should().Be(maxName);
        foreach (var domain in new[] { longLabel, longName, longIdnaLabel })
        {
            var act = () => DidUrlMapper.MapToLogUrl(DidPrefix + domain);
            act.Should().Throw<ArgumentException>();
        }
    }

    [Fact]
    public void Issue139_MapToLogUrl_UsesIdnaAndCanonicalPathWithoutChangingTheDid()
    {
        const string domain = "caf%C3%A9.example%3a8443";
        const string path = "donn%c3%a9es";
        var did = DidPrefix + domain + ":" + path;

        var log = DidUrlMapper.MapToLogUrl(did);

        log.AbsoluteUri.Should().Be("https://xn--caf-dma.example:8443/donn%C3%A9es/did.jsonl");
        DidUrlMapper.ExtractDomain(did).Should().Be(domain);
        DidUrlMapper.ExtractPath(did).Should().Be(path);
    }

    [Theory]
    [InlineData("example..com", null)]
    [InlineData("example.com%3A000443", null)]
    [InlineData("example.com", "documents//issuer")]
    [InlineData("example.com", "documents:issuer")]
    public async Task Issue139_Create_RejectsLocationOutsideWebVhGrammar(string domain, string? path)
    {
        var client = new RecordingWebVhHttpClient();
        var method = new DidWebVhMethod(client);
        var keyPair = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, new DefaultCryptoProvider());

        var act = () => method.CreateAsync(new DidWebVhCreateOptions
        {
            Domain = domain,
            Path = path,
            UpdateKey = signer
        });

        await act.Should().ThrowAsync<ArgumentException>();
        client.FetchCount.Should().Be(0);
    }

    [Fact]
    public async Task Issue139_Create_CanonicalizesEncodedPortSeparator()
    {
        var client = new MockWebVhHttpClient();
        var method = new DidWebVhMethod(client);
        var keyPair = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, new DefaultCryptoProvider());

        var result = await method.CreateAsync(new DidWebVhCreateOptions
        {
            Domain = "example.com%3a8443",
            UpdateKey = signer
        });

        result.Did.Value.Should().EndWith(":example.com%3A8443");
        result.DidDocument.AlsoKnownAs.Should().ContainSingle().Which.Should().Be("did:web:example.com%3A8443");
        var logUrl = DidUrlMapper.MapToLogUrl(result.Did.Value);
        logUrl.Port.Should().Be(8443);
        var log = (string)result.Artifacts![DidWebVhArtifacts.DidJsonl];
        client.SetLogResponse(logUrl, Encoding.UTF8.GetBytes(log));

        var resolved = await method.ResolveAsync(result.Did.Value);

        resolved.ResolutionMetadata.Error.Should().BeNull();
        resolved.DidDocument!.Id.Should().Be(result.Did);
    }

    private sealed class RecordingWebVhHttpClient : IWebVhHttpClient
    {
        public int FetchCount { get; private set; }

        public Task<byte[]?> FetchDidLogAsync(Uri logUrl, CancellationToken ct = default)
        {
            FetchCount++;
            return Task.FromResult<byte[]?>(null);
        }

        public Task<byte[]?> FetchWitnessFileAsync(Uri witnessUrl, CancellationToken ct = default)
        {
            FetchCount++;
            return Task.FromResult<byte[]?>(null);
        }
    }
}
