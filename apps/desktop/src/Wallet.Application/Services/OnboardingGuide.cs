using System.Text.Json;

namespace Wallet.Application.Services;

public sealed record GuideStep(string Heading, string Body);
public sealed record GuidePath(string Title, GuideStep[] Steps);

public sealed class OnboardingGuide
{
    public IReadOnlyList<GuidePath> Paths { get; }
    public GuidePath? Path { get; private set; }
    public int Index { get; private set; }
    public GuideStep? Current => Path?.Steps[Index];
    public bool HasNext => Path is not null && Index + 1 < Path.Steps.Length;

    public OnboardingGuide()
    {
        using var data = typeof(OnboardingGuide).Assembly.GetManifestResourceStream("Wallet.Onboarding.json")
            ?? throw new InvalidOperationException("Missing onboarding guide.");
        Paths = JsonSerializer.Deserialize<GuidePath[]>(data, JsonSerializerOptions.Web)
            ?? throw new InvalidOperationException("Invalid onboarding guide.");
    }

    public void Start(GuidePath path)
    {
        Path = path;
        Index = 0;
    }

    public void Next()
    {
        if (HasNext) Index++;
        else Reset();
    }

    public void Back()
    {
        if (Index > 0) Index--;
        else Reset();
    }

    public void Reset()
    {
        Path = null;
        Index = 0;
    }
}
