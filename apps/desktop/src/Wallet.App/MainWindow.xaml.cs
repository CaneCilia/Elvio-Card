using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Wallet.Application.Services;
using Windows.System;

namespace Wallet.App;

public sealed partial class MainWindow : Window
{
    private readonly WalletPreview preview = new();

    public MainWindow()
    {
        InitializeComponent();
        Category.ItemsSource = preview.Categories;
        Category.SelectedIndex = 0;
        Dashboard.KeyDown += OnKeyDown;
        Activated += (_, args) =>
        {
            if (args.WindowActivationState == WindowActivationState.Deactivated)
                HidePreview();
        };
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
