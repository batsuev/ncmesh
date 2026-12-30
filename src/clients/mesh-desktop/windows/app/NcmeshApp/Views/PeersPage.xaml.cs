using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NcmeshCore;

namespace NcmeshApp.Views;

public sealed partial class PeersPage : Page
{
    private VpnStore? _store;
    private string? _selectedPeerId;

    public PeersPage()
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
        KpiPeers.Text = $"{snap.Metrics.PeersOnline} / {snap.Metrics.PeersTotal}";
        KpiPaths.Text = $"{snap.Metrics.DirectPeers} / {snap.Metrics.RelayedPeers + snap.Metrics.TcpRelayedPeers}";
        KpiThroughput.Text = $"{snap.Metrics.RxMbps:F2} / {snap.Metrics.TxMbps:F2} Mbps";
        var exitPeer = snap.Peers.FirstOrDefault(p => p.IsActiveExit);
        KpiExit.Text = exitPeer is not null ? exitPeer.Name : "Mesh Only";
        ClearExitButton.IsEnabled = snap.ExitNodeId is not null;

        PeersList.ItemsSource = snap.Peers;
        if (_selectedPeerId is not null)
        {
            PeersList.SelectedItem = snap.Peers.FirstOrDefault(p => p.Id == _selectedPeerId);
        }
        UpdatePeerButtons();
    }

    private PeerModel? SelectedPeer => PeersList.SelectedItem as PeerModel;

    private void UpdatePeerButtons()
    {
        var has = SelectedPeer is not null;
        PingButton.IsEnabled = has;
        ReprobeButton.IsEnabled = has;
        UseExitButton.IsEnabled = has;
        DisconnectPeerButton.IsEnabled = has;
        RemovePeerButton.IsEnabled = has;
    }

    private void PeersList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        _selectedPeerId = SelectedPeer?.Id;
        UpdatePeerButtons();
    }

    private void PingButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null && SelectedPeer is { } peer)
        {
            _ = _store.PingPeerAsync(peer.Id);
        }
    }

    private void ReprobeButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null && SelectedPeer is { } peer)
        {
            _ = _store.ReprobePeerAsync(peer.Id);
        }
    }

    private void UseExitButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null && SelectedPeer is { } peer)
        {
            _ = _store.SetExitNodeAsync(peer.Id);
        }
    }

    private void ClearExitButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            _ = _store.SetExitNodeAsync(null);
        }
    }

    private void DisconnectPeerButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null && SelectedPeer is { } peer)
        {
            _ = _store.DisconnectPeerAsync(peer.Id);
        }
    }

    private void RemovePeerButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null && SelectedPeer is { } peer)
        {
            _ = _store.RemovePeerAsync(peer.Id);
        }
    }

    private void RenameButton_Click(object sender, RoutedEventArgs e)
    {
        var next = RenameBox.Text.Trim();
        if (_store is not null && SelectedPeer is { } peer && !string.IsNullOrEmpty(next))
        {
            RenameBox.Text = string.Empty;
            _ = _store.RenamePeerAsync(peer.Id, next);
        }
    }
}
