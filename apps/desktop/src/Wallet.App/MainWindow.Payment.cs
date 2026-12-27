using System.Globalization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Wallet.Infrastructure.Database;

namespace Wallet.App;

public sealed partial class MainWindow
{
    private PaymentFields? paymentFields;

    private sealed class PaymentFields
    {
        private readonly TextBox issuer, nickname;
        private readonly PasswordBox suffix;
        private readonly ComboBox month, year;

        public PaymentFields(StackPanel panel, PaymentReference? card, Action changed)
        {
            panel.Children.Add(new TextBlock {
                Text = "Use fictional details. Never enter a full card number, security code, PIN or one-time password. " +
                    "The nickname appears in the list. Leave it blank to use the issuer.",
                TextWrapping = TextWrapping.Wrap
            });
            TextBox Label(string header, string? value)
            {
                var box = new TextBox { Header = header, Text = value ?? "",
                    IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
                box.TextChanged += (_, _) => changed();
                panel.Children.Add(box);
                return box;
            }
            issuer = Label("Issuer (no numbers)", card?.Issuer);
            nickname = Label("Nickname (optional, no numbers)", card?.Nickname);
            // Validate the entire input. Truncating a pasted number could silently store the wrong digits.
            suffix = new PasswordBox { Header = "Last four digits only", Password = card?.Last4 ?? "",
                PasswordRevealMode = PasswordRevealMode.Peek };
            suffix.PasswordChanged += (_, _) => changed();
            panel.Children.Add(suffix);
            var expiry = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
            month = new ComboBox { Header = "Expiry month", PlaceholderText = "MM", Width = 120,
                ItemsSource = Enumerable.Range(1, 12).Select(n => n.ToString("D2", CultureInfo.InvariantCulture)).ToArray() };
            year = new ComboBox { Header = "Expiry year", PlaceholderText = "YYYY", Width = 120,
                ItemsSource = Enumerable.Range(2000, 200).Select(n => n.ToString(CultureInfo.InvariantCulture)).ToArray() };
            month.SelectedIndex = card == null ? -1 : card.ExpiryMonth - 1;
            year.SelectedIndex = card == null ? -1 : card.ExpiryYear - 2000;
            month.SelectionChanged += (_, _) => changed();
            year.SelectionChanged += (_, _) => changed();
            expiry.Children.Add(month);
            expiry.Children.Add(year);
            panel.Children.Add(expiry);
            issuer.Focus(FocusState.Programmatic);
        }

        public PaymentReference Value() => new(issuer.Text, suffix.Password,
            month.SelectedIndex + 1, year.SelectedIndex + 2000, nickname.Text);

        public void Clear()
        {
            issuer.Text = nickname.Text = suffix.Password = "";
            month.SelectedIndex = year.SelectedIndex = -1;
        }
    }

    private void NewPayment(object sender, RoutedEventArgs args)
    {
        if (!busy && CheckTimeout()) ShowPayment(null, null);
    }

    private void ShowPayment(NoteSummary? item, PaymentReference? card)
    {
        if (notes == null) return;
        ClearEditor();
        editing = item;
        VaultStatus.Text = "";
        VaultHeading.Text = item == null ? "New payment reference" : "Edit payment reference";
        NoteList.Visibility = Visibility.Collapsed;
        NoteEditor.Visibility = Visibility.Visible;
        DeleteNote.Visibility = item == null ? Visibility.Collapsed : Visibility.Visible;
        paymentFields = new PaymentFields(NoteFields, card, () => NoteConfirmation.IsChecked = false);
        VaultScroll.ChangeView(null, 0, null);
    }

    private async Task SavePayment(LocalNotes active, NoteSummary? item, PaymentReference card)
    {
        if (card.ValidationError() is { } error) { VaultStatus.Text = error; return; }
        if (NoteConfirmation.IsChecked != true)
        {
            VaultStatus.Text = "Confirm that you removed all full card numbers and security codes.";
            return;
        }
        await RunVault(() => { active.SavePayment(item, card); return active.List(); }, ShowNotes);
    }
}
