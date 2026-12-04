using System.Text.Json.Serialization;

namespace NetDid.Core.Model;

/// <summary>A resolved did:webvh witness policy. An empty object represents disabled witnessing.</summary>
public sealed record DidWebVhWitnessMetadata
{
    /// <summary>The number of required witness approvals, as a decimal string.</summary>
    [JsonPropertyName("threshold")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Threshold { get; init; }

    /// <summary>The witnesses in the active policy.</summary>
    [JsonPropertyName("witnesses")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<Entry>? Witnesses { get; init; }

    /// <summary>A witness identified by its DID.</summary>
    public sealed record Entry([property: JsonPropertyName("id")] string Id);

    internal IReadOnlyDictionary<string, object> ToPropertyDictionary()
    {
        var properties = new Dictionary<string, object>();
        if (Threshold is not null)
            properties["threshold"] = Threshold;
        if (Witnesses is not null)
        {
            properties["witnesses"] = Witnesses.Select(entry =>
                new Dictionary<string, object> { ["id"] = entry.Id }).ToList().AsReadOnly();
        }
        return properties;
    }
}
