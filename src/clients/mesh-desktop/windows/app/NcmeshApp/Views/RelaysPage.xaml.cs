using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NcmeshCore;

namespace NcmeshApp.Views;

public sealed partial class RelaysPage : Page
{
    private VpnStore? _store;

    public RelaysPage()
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
        DispatcherQueue.TryEnqueue(RefreshUi);
    }

    private void RefreshUi()
    {
        if (_store is null)
        {
            return;
        }
        var snap = _store.Snapshot;
        RelaySummaryText.Text = $"Configured Relays ({snap.Metrics.HealthyRelays}/{snap.Metrics.RelaysTotal} healthy)";
        RelaysList.ItemsSource = snap.Relays;
    }

    private void AddRelayButton_Click(object sender, RoutedEventArgs e)
    {
        var ep = RelayEndpointBox.Text.Trim();
        if (_store is not null && !string.IsNullOrEmpty(ep))
        {
            var isTcp = RelayProtoBox.SelectedIndex == 1;
            RelayEndpointBox.Text = string.Empty;
            _ = _store.AddRelayAsync(ep, isTcp);
        }
    }

    private void RemoveRelayButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null && RelaysList.SelectedItem is RelayModel relay)
        {
            _ = _store.RemoveRelayAsync(relay.Addr, relay.IsTcp);
        }
    }

    private void RestoreDefaultsButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            _ = _store.RestoreDefaultRelaysAsync();
        }
    }
}
