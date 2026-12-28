using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.Win32;
using Wallet.Application.Services;
using Wallet.Infrastructure.Database;
using Wallet.Security;
using VirtualKey = Windows.System.VirtualKey;

namespace Wallet.App;

public sealed partial class MainWindow
{
    private readonly string vaultFolder = GetVaultFolder();
    private static string GetVaultFolder()
    {
#if DEBUG
        if (Environment.GetCommandLineArgs().Contains("--temporary-notes"))
            return Path.Combine(Path.GetTempPath(), $"ElvioNotes-Test-{Environment.ProcessId}");
#endif
        return Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "ElvioCard", "TestNotes-v1");
    }
    private readonly DispatcherTimer idle = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly DispatcherQueue ui = Microsoft.UI.Dispatching.DispatcherQueue.GetForCurrentThread();
    private LocalNotes? notes;
    private NoteSummary? editing;
    private NoteSummary[] visibleNotes = [];
    private TextBox? titleBox, bodyBox;
    private PasswordBox? loginPassword;
    private long lastActivity;
    private int generation;
    private bool enrolling, busy, closed;

    private void InitializeVault()
    {
        UpdateVaultButton();
        Shell.AddHandler(UIElement.KeyDownEvent, new KeyEventHandler(VaultKey), true);
        Shell.AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler(VaultPointer), true);
        Shell.AddHandler(UIElement.PointerWheelChangedEvent, new PointerEventHandler(VaultPointer), true);
        idle.Tick += (_, _) => CheckTimeout();
        SystemEvents.SessionSwitch += SessionChanged;
        SystemEvents.PowerModeChanged += PowerChanged;
        Closed += (_, _) =>
        {
            closed = true;
            SystemEvents.SessionSwitch -= SessionChanged;
            SystemEvents.PowerModeChanged -= PowerChanged;
            LockVault();
        };
    }

    private void UpdateVaultButton() => LocalVault.Content = Path.Exists(vaultFolder)
        ? "Unlock test vault" : "Create test vault";

    private void SessionChanged(object sender, SessionSwitchEventArgs args) => RequestLock();
    private void PowerChanged(object sender, PowerModeChangedEventArgs args)
    {
        if (args.Mode is PowerModes.Suspend or PowerModes.Resume) RequestLock();
    }

    private void RequestLock()
    {
        Interlocked.Increment(ref generation);
        ui.TryEnqueue(DispatcherQueuePriority.High, LockVault);
    }

    private bool CheckTimeout()
    {
        if (VaultScreen.Visibility != Visibility.Visible) return false;
        if (Environment.TickCount64 - lastActivity < 120_000) return true;
        LockVault();
        return false;
    }

    private void VaultPointer(object sender, PointerRoutedEventArgs args)
    {
        if (CheckTimeout()) lastActivity = Environment.TickCount64;
    }

    private void VaultKey(object sender, KeyRoutedEventArgs args)
    {
        if (!CheckTimeout()) return;
        lastActivity = Environment.TickCount64;
        if (args.Key != VirtualKey.Escape) return;
        args.Handled = true;
        LockVault();
    }

    private void ShowVault(object sender, RoutedEventArgs args)
    {
        if (busy) return;
        enrolling = !Path.Exists(vaultFolder);
        Welcome.Visibility = Visibility.Collapsed;
        VaultScreen.Visibility = VaultAuth.Visibility = Visibility.Visible;
        VaultRepeat.Visibility = EnrollmentHint.Visibility = enrolling ? Visibility.Visible : Visibility.Collapsed;
        SubmitVault.Content = enrolling ? "Create test vault" : "Unlock";
        VaultHeading.Text = enrolling ? "Create a test vault" : "Unlock your vault";
        LockButton.Content = "Back";
        LockMessage.Text = VaultStatus.Text = "";
        VaultScroll.ChangeView(null, 0, null);
        lastActivity = Environment.TickCount64;
        idle.Start();
        VaultPassword.Focus(FocusState.Programmatic);
    }

    private void LeaveVault(object sender, RoutedEventArgs args) => LockVault();

    private void LockVault()
    {
        Interlocked.Increment(ref generation);
        idle.Stop();
        var previous = notes;
        notes = null;
        try
        {
            if (closed || VaultScreen.Visibility != Visibility.Visible) return;
            VaultScreen.Visibility = Visibility.Collapsed;
            VaultPassword.Password = VaultRepeat.Password = "";
            ClearEditor();
            NoteList.Visibility = Visibility.Collapsed;
            visibleNotes = [];
            NoteSearch.Text = "";
            NoteRows.Children.Clear();
            VaultHeading.Text = NoteCount.Text = VaultStatus.Text = "";
            Welcome.Visibility = Visibility.Visible;
            LockMessage.Text = previous == null ? "" : "Vault locked.";
            UpdateVaultButton();
        }
        finally { previous?.Dispose(); }
    }

    // Only apply results to the screen that requested them. A lock invalidates pending work.
    private async Task RunVault<T>(Func<T> work, Action<T> apply, Action<T>? discard = null)
    {
        if (busy || !CheckTimeout()) return;
        var stamp = Volatile.Read(ref generation);
        busy = true;
        LocalVault.IsEnabled = VaultScroll.IsEnabled = false;
        VaultProgress.Visibility = Visibility.Visible;
        VaultStatus.Text = "";
        try
        {
            var value = await Task.Run(work);
            if (closed || stamp != Volatile.Read(ref generation) || !CheckTimeout()) discard?.Invoke(value);
            else apply(value);
        }
        catch (Exception)
        {
            if (closed || stamp != Volatile.Read(ref generation)) return;
            if (notes == null)
            {
                if (enrolling && Path.Exists(vaultFolder))
                {
                    LockVault();
                    LockMessage.Text = "A vault already exists. Try unlocking it.";
                }
                else VaultStatus.Text = enrolling ? "Could not create the vault. Check your storage and try again."
                    : "Could not unlock. Check the password and this Windows account.";
            }
            else
            {
                LockVault();
                LockMessage.Text = "Vault locked. Check your password and unlock to reload the records.";
            }
        }
        finally
        {
            busy = false;
            if (!closed)
            {
                LocalVault.IsEnabled = VaultScroll.IsEnabled = true;
                VaultProgress.Visibility = Visibility.Collapsed;
                UpdateVaultButton();
            }
        }
    }

    private async void OpenVault(object sender, RoutedEventArgs args)
    {
        var password = VaultPassword.Password;
        var repeat = enrolling ? VaultRepeat.Password : null;
        if (repeat != null)
        {
            var policy = PasswordPolicy.Check(password, repeat);
            if (!policy.Accepted) { VaultStatus.Text = policy.Message; return; }
        }
        if (password.Length == 0) { VaultStatus.Text = "Enter your test password."; return; }
        VaultPassword.Password = VaultRepeat.Password = "";
        await RunVault(() =>
        {
            var opened = LocalNotes.Open(vaultFolder, password, repeat);
            try { return (Session: opened, Rows: opened.List()); }
            catch { opened.Dispose(); throw; }
        }, result =>
        {
            notes = result.Session;
            VaultAuth.Visibility = Visibility.Collapsed;
            LockButton.Content = "Lock";
            ShowNotes(result.Rows);
        }, result => result.Session.Dispose());
    }

    private void ClearEditor()
    {
        editing = null;
        RecordPrompt.Visibility = Visibility.Collapsed;
        identityFields?.Clear();
        identityFields = null;
        paymentFields?.Clear();
        paymentFields = null;
        ReauthPassword.Password = "";
        if (loginPassword != null) loginPassword.Password = "";
        loginPassword = null;
        if (titleBox != null) titleBox.Text = "";
        if (bodyBox != null) bodyBox.Text = "";
        titleBox = bodyBox = null;
        NoteFields.Children.Clear();
        NoteConfirmation.IsChecked = false;
        NoteEditor.Visibility = ConfirmDelete.Visibility = Visibility.Collapsed;
    }

    private void ShowNotes(NoteSummary[] rows)
    {
        ClearEditor();
        visibleNotes = rows;
        NoteSearch.Text = "";
        RenderNotes();
        VaultScroll.ChangeView(null, 0, null);
    }

    private void FilterNotes(object sender, TextChangedEventArgs args)
    {
        if (notes != null && NoteList.Visibility == Visibility.Visible) RenderNotes();
    }

    private void RenderNotes()
    {
        var rows = LocalNotes.FilterTitles(visibleNotes, NoteSearch.Text);
        NoteRows.Children.Clear();
        VaultHeading.Text = "My vault";
        NoteList.Visibility = Visibility.Visible;
        NoteCount.Text = rows.Length switch { 0 when visibleNotes.Length > 0 => "No matching records.",
            0 => "Choose a record type above to add your first fictional record.",
            1 => "1 encrypted record", _ => $"{rows.Length} encrypted records" };
        foreach (var item in rows.OrderBy(n => n.Title, StringComparer.CurrentCultureIgnoreCase))
        {
            var button = new Button { Content = $"{item.Kind}  ·  {item.Title}", Tag = item,
                HorizontalAlignment = HorizontalAlignment.Stretch,
                HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new Thickness(16, 12, 16, 12) };
            button.Click += EditNote;
            NoteRows.Children.Add(button);
        }
    }

    private void NewNote(object sender, RoutedEventArgs args)
    {
        if (!busy && CheckTimeout()) ShowEditor(null, "");
    }

    private async void EditNote(object sender, RoutedEventArgs args)
    {
        if (notes is not { } active || sender is not Button { Tag: NoteSummary item }) return;
        if (busy || !CheckTimeout()) return;
        if (item.Kind != VaultItemKind.Note)
        {
            ClearEditor();
            editing = item;
            NoteList.Visibility = Visibility.Collapsed;
            RecordPrompt.Visibility = Visibility.Visible;
            VaultHeading.Text = item.Title;
            VaultStatus.Text = "";
            VaultScroll.ChangeView(null, 0, null);
            ReauthPassword.Focus(FocusState.Programmatic);
            return;
        }
        await RunVault(() => active.Body(item), body => ShowEditor(item, body));
    }

    private void NewLogin(object sender, RoutedEventArgs args)
    {
        if (!busy && CheckTimeout()) ShowEditor(null, "", "");
    }

    private async void OpenProtectedRecord(object sender, RoutedEventArgs args)
    {
        if (notes is not { } active || editing is not { } item || busy) return;
        var password = ReauthPassword.Password;
        ReauthPassword.Password = "";
        if (password.Length == 0) { VaultStatus.Text = "Enter your vault password."; return; }
        if (item.Kind == VaultItemKind.Identity)
            await RunVault(() => active.OpenIdentity(item, password), card => ShowIdentity(item, card));
        else if (item.Kind == VaultItemKind.Payment)
            await RunVault(() => active.OpenPayment(item, password), card => ShowPayment(item, card));
        else if (item.IsCredential)
            await RunVault(() => active.OpenCredential(item, password),
                details => ShowEditor(item, details.Username, details.Password));
    }

    private void ShowEditor(NoteSummary? item, string body, string? password = null)
    {
        if (notes == null) return;
        ClearEditor();
        editing = item;
        VaultStatus.Text = "";
        bool login = password != null;
        VaultHeading.Text = (item == null ? "New " : "Edit ") + (login ? "login" : "note");
        NoteList.Visibility = Visibility.Collapsed;
        NoteEditor.Visibility = Visibility.Visible;
        DeleteNote.Visibility = item == null ? Visibility.Collapsed : Visibility.Visible;
        titleBox = new TextBox { Header = login ? "Service (128 characters)" : "Title (128 characters)", Text = item?.Title ?? "",
            IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
        bodyBox = new TextBox { Header = login ? "Username (320 characters)" : "Note (8,192 characters)",
            Text = body, AcceptsReturn = !login, TextWrapping = TextWrapping.Wrap, MinHeight = login ? 32 : 140, MaxHeight = 300,
            IsSpellCheckEnabled = false, IsTextPredictionEnabled = false };
        NoteFields.Children.Add(titleBox);
        NoteFields.Children.Add(bodyBox);
        if (password != null)
        {
            loginPassword = new PasswordBox { Header = "Fictional login password (4,096 characters)",
                PasswordRevealMode = PasswordRevealMode.Peek, Password = password };
            loginPassword.PasswordChanged += (_, _) => NoteConfirmation.IsChecked = false;
            NoteFields.Children.Add(loginPassword);
        }
        titleBox.TextChanged += (_, _) => NoteConfirmation.IsChecked = false;
        bodyBox.TextChanged += (_, _) => NoteConfirmation.IsChecked = false;
        VaultScroll.ChangeView(null, 0, null);
        titleBox.Focus(FocusState.Programmatic);
    }

    private async void CancelEdit(object sender, RoutedEventArgs args)
    {
        if (notes is { } active) await RunVault(active.List, ShowNotes);
    }

    private async void SaveNote(object sender, RoutedEventArgs args)
    {
        if (notes is not { } active) return;
        if (paymentFields != null)
        {
            await SavePayment(active, editing, paymentFields.Value());
            return;
        }
        if (identityFields != null)
        {
            await SaveIdentity(active, editing, identityFields.Value());
            return;
        }
        if (titleBox == null || bodyBox == null) return;
        var title = titleBox.Text;
        var text = bodyBox.Text;
        var item = editing;
        var password = loginPassword?.Password;
        if (string.IsNullOrWhiteSpace(title) || string.IsNullOrWhiteSpace(text) ||
            title.EnumerateRunes().Count() > 128 || text.EnumerateRunes().Count() > (password == null ? 8192 : 320) ||
            password != null && (password.Length == 0 || password.EnumerateRunes().Count() > 4096))
        {
            VaultStatus.Text = "Fill in all fields within the displayed limits.";
            return;
        }
        if (PaymentContent.IsProhibited(title) || PaymentContent.IsProhibited(text) ||
            password != null && PaymentContent.IsProhibited(password))
        {
            VaultStatus.Text = "Remove possible payment details before saving.";
            return;
        }
        if (NoteConfirmation.IsChecked != true)
        {
            VaultStatus.Text = "Check the record for payment details and confirm before saving.";
            return;
        }
        await RunVault(() =>
        {
            if (password == null) active.Save(item, title, text);
            else active.SaveCredential(item, title, text, password);
            return active.List();
        }, ShowNotes);
    }

    private void AskDelete(object sender, RoutedEventArgs args) => ConfirmDelete.Visibility = Visibility.Visible;
    private void KeepNote(object sender, RoutedEventArgs args) => ConfirmDelete.Visibility = Visibility.Collapsed;

    private async void RemoveNote(object sender, RoutedEventArgs args)
    {
        if (notes is not { } active || editing is not { } item || ConfirmDelete.Visibility != Visibility.Visible) return;
        await RunVault(() => { active.Delete(item); return active.List(); }, ShowNotes);
    }
}
