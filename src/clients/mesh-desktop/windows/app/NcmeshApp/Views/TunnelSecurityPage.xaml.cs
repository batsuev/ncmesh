using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NcmeshCore;
using Windows.ApplicationModel.DataTransfer;

namespace NcmeshApp.Views;

public sealed partial class TunnelSecurityPage : Page
{
    private VpnStore? _store;
    private bool _syncingToggles;

    public TunnelSecurityPage()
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
            _ = _store.RefreshDiagnosticsAsync();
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
        _syncingToggles = true;
        try
        {
            RelayOnlyToggle.IsOn = snap.RelayOnly;
            CommunityRelaysToggle.IsOn = snap.CommunityRelaysEnabled;
            SplitDnsToggle.IsOn = snap.SplitDns;
            CgnatIpv4Toggle.IsOn = snap.CgnatIpv4;
            InboundPairingToggle.IsOn = snap.InboundPairingAllowed;
        }
        finally
        {
            _syncingToggles = false;
        }

        SeedCustodyText.Text = $"Seed custody: {_store.SeedCustodyPosture}";
        OverlayPrefixText.Text = $"IPv6 {snap.OverlayIpv6Prefix} (DNS {snap.OverlayIpv6Dns}) · IPv4 {snap.CgnatIpv4Prefix} · MTU {snap.Mtu}";
        ProbeSourceText.Text = $"Host probe: {snap.AddressSpaceProbeSource}";
        SecurityCountersText.Text =
            $"Anti-spoof drops: {snap.Metrics.SpoofDropsTotal} · Duplicate identity rejections: {snap.Metrics.DuplicatePeerDetections} · DNS answered: {snap.Metrics.DnsQueriesAnswered} · PQ rekeys: {snap.Metrics.TotalRekeys}";
        DiagnosticsBox.Text = _store.DiagnosticsText;
    }

    private void RelayOnlyToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_syncingToggles && _store is not null)
        {
            _ = _store.SetRelayOnlyAsync(RelayOnlyToggle.IsOn);
        }
    }

    private void CommunityRelaysToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_syncingToggles && _store is not null)
        {
            _ = _store.SetCommunityRelaysEnabledAsync(CommunityRelaysToggle.IsOn);
        }
    }

    private void SplitDnsToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_syncingToggles && _store is not null)
        {
            _ = _store.SetSplitDnsAsync(SplitDnsToggle.IsOn);
        }
    }

    private void CgnatIpv4Toggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_syncingToggles && _store is not null)
        {
            _ = _store.SetCgnatIpv4Async(CgnatIpv4Toggle.IsOn);
        }
    }

    private void InboundPairingToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (!_syncingToggles && _store is not null)
        {
            _ = _store.SetInboundPairingAllowedAsync(InboundPairingToggle.IsOn);
        }
    }

    private void WakeButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            _ = _store.NotifyWakeAsync();
        }
    }

    private void RefreshDiagButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            _ = _store.RefreshDiagnosticsAsync();
        }
    }

    private void CopyDiagButton_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(DiagnosticsBox.Text))
        {
            var dp = new DataPackage();
            dp.SetText(DiagnosticsBox.Text);
            Clipboard.SetContent(dp);
        }
    }
}
