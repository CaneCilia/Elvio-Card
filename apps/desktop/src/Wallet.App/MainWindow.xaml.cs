using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Wallet.Application.Services;
using Windows.System;

namespace Wallet.App;

public sealed partial class MainWindow : Window
{
    private readonly WalletPreview preview = new();

    private readonly OnboardingGuide guide = new();

    public MainWindow()
    {
        InitializeComponent();
        InitializeVault();
        Create.Content = guide.Paths[0].Title;
        Restore.Content = guide.Paths[1].Title;
        Welcome.KeyDown += (_, e) =>
        {
            if (e.Key != VirtualKey.Escape || guide.Path is null) return;
            guide.Reset();
            RenderGuide();
            e.Handled = true;
        };
        Master.PasswordChanged += (_, _) => ValidatePassword();
        Confirmation.PasswordChanged += (_, _) => ValidatePassword();
        Category.ItemsSource = preview.Categories;
        Category.SelectedIndex = 0;
        Dashboard.KeyDown += OnKeyDown;
        Activated += (_, args) =>
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
            {
                LockVault();
                guide.Reset();
                RenderGuide(false);
                HidePreview();
            }
        };
    }

    private void StartGuide(object sender, RoutedEventArgs args)
    {
        guide.Start(guide.Paths[ReferenceEquals(sender, Create) ? 0 : 1]);
        RenderGuide();
    }

    private void NextStep(object sender, RoutedEventArgs args)
    {
        if (PasswordForm.Visibility == Visibility.Visible &&
            !PasswordPolicy.Check(Master.Password, Confirmation.Password).Accepted) return;
        guide.Next();
        RenderGuide();
    }

    private void PreviousStep(object sender, RoutedEventArgs args)
    {
        guide.Back();
        RenderGuide();
    }

    private void ToggleReveal(object sender, RoutedEventArgs args)
    {
        Master.PasswordRevealMode = Confirmation.PasswordRevealMode =
            Reveal.IsChecked == true ? PasswordRevealMode.Visible : PasswordRevealMode.Hidden;
    }

    private void ValidatePassword()
    {
        var result = PasswordPolicy.Check(Master.Password, Confirmation.Password);
        Advance.IsEnabled = result.Accepted;
        Feedback.Text = result.Message;
        Strength.Text = result.Status switch
        {
            "short" or "common" => "Strength estimate: weak",
            "invalid" or "long" => "",
            _ => result.Length >= 24 ? "Length: 24+ characters" : "Minimum length met"
        };
    }

    private void RenderGuide(bool focus = true)
    {
        Master.PasswordRevealMode = Confirmation.PasswordRevealMode = PasswordRevealMode.Hidden;
        Master.Password = Confirmation.Password = "";
        Reveal.IsChecked = false;
        PasswordForm.Visibility = Visibility.Collapsed;
        Advance.IsEnabled = true;
        Welcome.ChangeView(null, 0, null);
        if (guide.Path is null || guide.Current is null)
        {
            Guide.Visibility = Visibility.Collapsed;
            Choices.Visibility = Visibility.Visible;
            if (focus) Create.Focus(FocusState.Programmatic);
            return;
        }
        Choices.Visibility = Visibility.Collapsed;
        Guide.Visibility = Visibility.Visible;
        ProgressLabel.Text = $"{guide.Path.Title}  /  {guide.Index + 1} of {guide.Path.Steps.Length}";
        Heading.Text = guide.Current.Heading;
        BodyText.Text = guide.Current.Body;
        Advance.Content = guide.HasNext ? "Next" : "Return to welcome";
        if (ReferenceEquals(guide.Path, guide.Paths[0]) && guide.Index == 0)
        {
            PasswordForm.Visibility = Visibility.Visible;
            ValidatePassword();
            Master.Focus(FocusState.Programmatic);
        }
        else Advance.Focus(FocusState.Programmatic);
    }

    private void ShowPreview(object sender, RoutedEventArgs args)
    {
        Welcome.Visibility = Visibility.Collapsed;
        Dashboard.Visibility = Visibility.Visible;
        Refresh();
        Search.Focus(FocusState.Programmatic);
    }

    private void HidePreview()
    {
        Dashboard.Visibility = Visibility.Collapsed;
        Welcome.Visibility = Visibility.Visible;
        Search.Text = "";
        Category.SelectedIndex = 0;
        Cards.ItemsSource = null;
    }

    private void ClosePreview(object sender, RoutedEventArgs args)
    {
        HidePreview();
        ShowButton.Focus(FocusState.Programmatic);
    }

    private void OnKeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key != VirtualKey.Escape) return;
        ClosePreview(sender, args);
        args.Handled = true;
    }

    private void ResetFilters(object sender, RoutedEventArgs args)
    {
        Category.SelectedIndex = 0;
        Search.Text = "";
        Search.Focus(FocusState.Programmatic);
    }

    private void SearchChanged(object sender, TextChangedEventArgs args) => Refresh();
    private void CategoryChanged(object sender, SelectionChangedEventArgs args) => Refresh();

    private void Refresh()
    {
        if (Dashboard.Visibility != Visibility.Visible || Category.SelectedItem is not string category)
            return;
        var rows = preview.Filter(category, Search.Text);
        Cards.ItemsSource = rows;
        CountLabel.Text = rows.Length == 1 ? "1 item" : $"{rows.Length} items";
        Empty.Visibility = rows.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
        Results.Visibility = rows.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        Results.ChangeView(null, 0, null);
    }
}
