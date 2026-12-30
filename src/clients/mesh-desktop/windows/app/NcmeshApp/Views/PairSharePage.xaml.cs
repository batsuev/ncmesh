using System.ComponentModel;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NcmeshCore;
using Windows.ApplicationModel.DataTransfer;

namespace NcmeshApp.Views;

public sealed partial class PairSharePage : Page
{
    private VpnStore? _store;

    public PairSharePage()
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
        if (e.PropertyName == nameof(VpnStore.ShareUri))
        {
            DispatcherQueue.TryEnqueue(RefreshUi);
        }
    }

    private void RefreshUi()
    {
        if (_store is not null)
        {
            ShareUriBox.Text = _store.ShareUri;
        }
    }

    private void PairUriBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        var text = PairUriBox.Text.Trim();
        if (string.IsNullOrEmpty(text))
        {
            UriPreviewText.Text = "Paste a private or public ncmesh:// URI to preview overlay IPv6/IPv4.";
            PairButton.IsEnabled = false;
            return;
        }
        var preview = VpnFfiBridge.ParseUriPreview(text);
        if (preview.Valid)
        {
            UriPreviewText.Text = $"Valid {(preview.IsPermanentPrivate ? "permanent private" : "public NodeId")} · {preview.ShortId} · IPv6 {preview.OverlayIpv6} · IPv4 {preview.CgnatIpv4}";
            PairButton.IsEnabled = true;
        }
        else
        {
            UriPreviewText.Text = $"Invalid URI: {preview.Error ?? "parse error"}";
            PairButton.IsEnabled = false;
        }
    }

    private void PairButton_Click(object sender, RoutedEventArgs e)
    {
        var uri = PairUriBox.Text.Trim();
        if (_store is not null && !string.IsNullOrEmpty(uri))
        {
            PairUriBox.Text = string.Empty;
            _ = _store.PairUriAsync(uri);
        }
    }

    private void GenerateShareButton_Click(object sender, RoutedEventArgs e)
    {
        if (_store is not null)
        {
            _ = _store.RefreshShareUriAsync(
                PermanentPrivateCheck.IsChecked == true,
                IncludeRelaysCheck.IsChecked == true,
                IncludeDirectCheck.IsChecked == true);
        }
    }

    private void CopyShareButton_Click(object sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrWhiteSpace(ShareUriBox.Text))
        {
            var dp = new DataPackage();
            dp.SetText(ShareUriBox.Text);
            Clipboard.SetContent(dp);
        }
    }
}
