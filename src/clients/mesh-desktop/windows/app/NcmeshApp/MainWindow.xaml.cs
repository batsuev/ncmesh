using System.ComponentModel;
using Microsoft.UI.Composition.SystemBackdrops;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using NcmeshApp.Views;
using NcmeshCore;
using Windows.Graphics;

namespace NcmeshApp;

public sealed partial class MainWindow : Window
{
    private readonly VpnStore _store;
    private bool _updatingSelectors;

    public MainWindow(VpnStore store)
    {
        _store = store;
        InitializeComponent();

        if (MicaController.IsSupported())
        {
            SystemBackdrop = new MicaBackdrop();
        }

        var layout = _store.Settings.Layout;
        AppWindow.Resize(new SizeInt32(layout.WindowDefaultWidth, layout.WindowDefaultHeight));

        _store.PropertyChanged += Store_PropertyChanged;
        NavView.SelectedItem = NavView.MenuItems[1]; // Peers & Paths
        NavigateToTag("peers");
        SyncHeaderFromStore();
    }

    private void Store_PropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        DispatcherQueue.TryEnqueue(SyncHeaderFromStore);
    }

    private void SyncHeaderFromStore()
    {
        _updatingSelectors = true;
        try
        {
            ModeSelector.SelectedIndex = _store.Mode == RuntimeMode.WindowsService ? 0 : 1;

            var idList = _store.Identities.Identities.Select(i => i.Id).ToList();
            if (idList.Count == 0)
            {
                idList.Add(_store.SelectedIdentityId);
            }
            if (!IdentitySelector.Items.Cast<object>().Select(x => x.ToString()).SequenceEqual(idList))
            {
                IdentitySelector.Items.Clear();
                foreach (var id in idList)
                {
                    IdentitySelector.Items.Add(id);
                }
            }
            IdentitySelector.SelectedItem = _store.SelectedIdentityId;
        }
        finally
        {
            _updatingSelectors = false;
        }

        var running = _store.Snapshot.Running;
        StatusPillText.Text = running
            ? $"Connected · {_store.Snapshot.Metrics.PeersOnline}/{_store.Snapshot.Metrics.PeersTotal} peers"
            : "Disconnected";
        ConnectButton.Content = running ? "Disconnect" : "Connect";
        ConnectButton.IsEnabled = !_store.IsBusy;

        FooterFqdn.Text = string.IsNullOrWhiteSpace(_store.Snapshot.Local.Fqdn)
            ? "Initializing…"
            : _store.Snapshot.Local.Fqdn;
        FooterIpv6.Text = string.IsNullOrWhiteSpace(_store.Snapshot.Local.OverlayIpv6)
            ? _store.Snapshot.OverlayIpv6Prefix
            : _store.Snapshot.Local.OverlayIpv6;
        FooterMode.Text = _store.ModeLabel;

        if (_store.Toast is { } toast)
        {
            ToastBar.Message = toast.Message;
            ToastBar.Severity = toast.Tone switch
            {
                SemanticTone.Success => InfoBarSeverity.Success,
                SemanticTone.Warning => InfoBarSeverity.Warning,
                SemanticTone.Error => InfoBarSeverity.Error,
                _ => InfoBarSeverity.Informational,
            };
            ToastBar.IsOpen = true;
        }
        else
        {
            ToastBar.IsOpen = false;
        }
    }

    private void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.SelectedItemContainer?.Tag is string tag)
        {
            NavigateToTag(tag);
        }
    }

    private void NavigateToTag(string tag)
    {
        var pageType = tag switch
        {
            "peers" => typeof(PeersPage),
            "relays" => typeof(RelaysPage),
            "pair" => typeof(PairSharePage),
            "identities" => typeof(IdentitiesPage),
            "events" => typeof(LiveEventsPage),
            "security" => typeof(TunnelSecurityPage),
            _ => typeof(PeersPage),
        };
        if (ContentFrame.CurrentSourcePageType != pageType)
        {
            ContentFrame.Navigate(pageType, _store);
        }
    }

    private void ModeSelector_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_updatingSelectors)
        {
            return;
        }
        var target = ModeSelector.SelectedIndex == 0 ? RuntimeMode.WindowsService : RuntimeMode.LocalMesh;
        _ = _store.SwitchModeAsync(target);
    }

    private void IdentitySelector_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_updatingSelectors || IdentitySelector.SelectedItem is not string id)
        {
            return;
        }
        _ = _store.SelectIdentityAsync(id);
    }

    private void ConnectButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store.Snapshot.Running)
        {
            _ = _store.DisconnectAsync();
        }
        else
        {
            _ = _store.ConnectAsync();
        }
    }

    private void RefreshButton_Click(object sender, RoutedEventArgs e)
    {
        _ = _store.RefreshAsync();
    }

    private void ToastBar_CloseButtonClick(InfoBar sender, object args)
    {
        _store.DismissToast();
    }
}
