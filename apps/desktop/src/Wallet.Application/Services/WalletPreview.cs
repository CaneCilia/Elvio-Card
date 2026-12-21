using System.Text.Json;

namespace Wallet.Application.Services;

public sealed record PreviewItem(string Category, string Title, string Subtitle, string Detail);

public sealed class WalletPreview
{
    private readonly PreviewItem[] items;
    public IReadOnlyList<string> Categories { get; }

    public WalletPreview()
    {
        using var data = typeof(WalletPreview).Assembly.GetManifestResourceStream("Wallet.Preview.json")
            ?? throw new InvalidOperationException("Missing sample records.");
        items = JsonSerializer.Deserialize<PreviewItem[]>(data, JsonSerializerOptions.Web)
            ?? throw new InvalidOperationException("Invalid sample records.");
        Categories = ["All", .. items.Select(x => x.Category).Distinct()];
    }

    public PreviewItem[] Filter(string category, string query)
    {
        var term = query.Trim();
        bool Matches(string value) => value.Contains(term, StringComparison.OrdinalIgnoreCase);
        return items.Where(item =>
            (category == "All" || item.Category == category) &&
            (Matches(item.Title) || Matches(item.Subtitle) || Matches(item.Category))).ToArray();
    }
}
