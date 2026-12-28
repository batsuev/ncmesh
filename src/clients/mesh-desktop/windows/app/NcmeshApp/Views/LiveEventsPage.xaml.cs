using System.ComponentModel;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using NcmeshCore;

namespace NcmeshApp.Views;

public sealed partial class LiveEventsPage : Page
{
    private VpnStore? _store;
    private string _filter = "all";

    public LiveEventsPage()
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

    private void FilterBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (FilterBox.SelectedItem is ComboBoxItem item && item.Tag is string tag)
        {
            _filter = tag;
            RefreshUi();
        }
    }

    private void RefreshUi()
    {
        if (_store is null)
        {
            return;
        }
        var items = _store.Snapshot.Events;
        EventsList.ItemsSource = _filter == "all"
            ? items
            : items.Where(ev => string.Equals(ev.Kind, _filter, StringComparison.OrdinalIgnoreCase)).ToList();
    }
}
