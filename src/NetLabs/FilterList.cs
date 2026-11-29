using System.Text.Json.Serialization;

namespace NetLabs;

/// <summary>A filter list of the DNS filter: shared by Net Labs and Net Labs Home.</summary>
public sealed class FilterList
{
    public string Name { get; set; } = "";
    public string Source { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public int Rules { get; set; }
    public DateTime? Updated { get; set; }
    public string? Error { get; set; }

    [JsonIgnore]
    public string Info => Error is not null ? $"Not updated: {Error}"
        : Updated is null ? "Not downloaded yet"
        : $"{Rules:N0} rules · updated {Updated:yyyy-MM-dd HH:mm}";

    /// <summary>How many of its rules no list above it already has (known once the rules are built).</summary>
    [JsonIgnore] public int? New { get; set; }

    // The two lines on the right of a list's row on the Filters page.
    [JsonIgnore] public string RulesText => Updated is null ? "" : New is int n && n < Rules ? $"{Rules:N0} rules · {n:N0} new" : $"{Rules:N0} rules";
    [JsonIgnore] public string WhenText => Error is not null ? "Not updated" : Updated is null ? "Not downloaded yet" : $"{Updated:yyyy-MM-dd HH:mm}";
    [JsonIgnore] public bool HasError => Error is not null;
    [JsonIgnore] public string RemoveName => $"Remove {Name}";
}
