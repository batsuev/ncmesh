using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NcmeshCore;

namespace NcmeshApp.Views;

public sealed partial class IdentitiesPage : Page
{
    private VpnStore? _store;

    public IdentitiesPage()
    {
        InitializeComponent();
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        if (e.Parameter is VpnStore store)
        {
            _store = store;
            _store.PropertyChanged += Store_PropertyChanged;
            RefreshUi();
        }
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        if (_store is not null)
        {
            _store.PropertyChanged -= Store_PropertyChanged;
        }
        base.OnNavigatedFrom(e);
    }

    private void Store_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(VpnStore.Identities))
        {
            DispatcherQueue.TryEnqueue(RefreshUi);
        }
    }

    private void RefreshUi()
    {
        if (_store is null)
        {
            return;
        }
        IdentitiesList.ItemsSource = _store.Identities.Identities;
    }

    private string TargetIdentityId() =>
        (IdentitiesList.SelectedItem as IdentitySummary)?.Id ?? _store?.SelectedIdentityId ?? "default";

    private void CreateIdentityButton_Click(object sender, RoutedEventArgs e)
    {
        var id = NewIdentityBox.Text.Trim();
        if (_store is not null && !string.IsNullOrEmpty(id))
        {
            var eph = EphemeralCheck.IsChecked == true;
            NewIdentityBox.Text = string.Empty;
            _ = _store.CreateIdentityAsync(id, eph, autoStart: true);
        }
    }

    private void StartIdentityButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            _ = _store.StartIdentityAsync(TargetIdentityId());
        }
    }

    private void StopIdentityButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            _ = _store.StopIdentityAsync(TargetIdentityId());
        }
    }

    private void DeleteIdentityButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            _ = _store.DeleteIdentityAsync(TargetIdentityId());
        }
    }

    private async void ExportBackupButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null)
        {
            return;
        }
        var res = await _store.ExportIdentityBackupAsync(TargetIdentityId(), BackupPassphraseBox.Password);
        if (res.Ok && !string.IsNullOrEmpty(res.Armored))
        {
            BackupArmoredBox.Text = res.Armored;
            BackupStatusText.Text = $"Exported {res.ShortId} ({res.PeerFiles} peer files).";
        }
        else
        {
            BackupStatusText.Text = $"Export failed: {res.Error ?? "unknown error"}";
        }
    }

    private async void ImportBackupButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is null)
        {
            return;
        }
        var res = await _store.ImportIdentityBackupAsync(
            TargetIdentityId(),
            BackupArmoredBox.Text.Trim(),
            BackupPassphraseBox.Password);
        BackupStatusText.Text = res.Ok
            ? $"Imported {res.ShortId} ({res.PeerFiles} peer files)."
            : $"Import failed: {res.Error ?? "unknown error"}";
    }
}
