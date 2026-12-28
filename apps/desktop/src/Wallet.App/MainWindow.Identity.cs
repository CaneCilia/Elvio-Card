using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Wallet.Infrastructure.Database;

namespace Wallet.App;

public sealed partial class MainWindow
{
    private IdentityFields? identityFields;

    private sealed class IdentityFields
    {
        private readonly TextBox type, holder, issuer, issued, expires;
        private readonly PasswordBox suffix;

        public IdentityFields(StackPanel panel, IdentityCard? card, Action changed)
        {
            TextBox Field(string header, string? value)
            {
                var box = new TextBox { Header = header, Text = value ?? "",
                    IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
                box.TextChanged += (_, _) => changed();
                panel.Children.Add(box);
                return box;
            }

            panel.Children.Add(new TextBlock {
                Text = "The document type appears in the list. Never enter a full identification number.",
                TextWrapping = TextWrapping.Wrap
            });
            type = Field("Document type", card?.DocumentType);
            holder = Field("Holder", card?.Holder);
            issuer = Field("Issuer", card?.Issuer);
            suffix = new PasswordBox { Header = "Last four digits (optional)",
                Password = card?.Last4 ?? "", PasswordRevealMode = PasswordRevealMode.Peek };
            suffix.PasswordChanged += (_, _) => changed();
            panel.Children.Add(suffix);
            issued = Field("Issued on (optional, YYYY-MM-DD)", card?.IssuedOn);
            expires = Field("Expires on (optional, YYYY-MM-DD)", card?.ExpiresOn);
            type.Focus(FocusState.Programmatic);
        }

        public IdentityCard Value() => new(type.Text, holder.Text, issuer.Text,
            suffix.Password, issued.Text, expires.Text);

        public void Clear()
        {
            type.Text = holder.Text = issuer.Text = issued.Text = expires.Text = suffix.Password = "";
        }
    }

    private void NewIdentity(object sender, RoutedEventArgs args)
    {
        if (!busy && CheckTimeout()) ShowIdentity(null, null);
    }

    private void ShowIdentity(NoteSummary? item, IdentityCard? card)
    {
        if (notes == null) return;
        ClearEditor();
        editing = item;
        VaultStatus.Text = "";
        VaultHeading.Text = item == null ? "New identity card" : "Edit identity card";
        NoteList.Visibility = Visibility.Collapsed;
        NoteEditor.Visibility = Visibility.Visible;
        DeleteNote.Visibility = item == null ? Visibility.Collapsed : Visibility.Visible;
        identityFields = new IdentityFields(NoteFields, card, () => NoteConfirmation.IsChecked = false);
        VaultScroll.ChangeView(null, 0, null);
    }

    private async Task SaveIdentity(LocalNotes active, NoteSummary? item, IdentityCard card)
    {
        if (card.ValidationError() is { } error) { VaultStatus.Text = error; return; }
        if (NoteConfirmation.IsChecked != true)
        {
            VaultStatus.Text = "Check the record for payment details and confirm before saving.";
            return;
        }
        await RunVault(() => { active.SaveIdentity(item, card); return active.List(); }, ShowNotes);
    }
}
