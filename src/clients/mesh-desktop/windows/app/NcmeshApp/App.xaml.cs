using Microsoft.UI.Xaml;
using NcmeshCore;

namespace NcmeshApp;

public partial class App : Application
{
    private MainWindow? _window;
    public VpnStore Store { get; } = new();

    public App()
    {
        InitializeComponent();
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _window = new MainWindow(Store);
        _window.Closed += (_, _) => Store.Dispose();
        _window.Activate();
        _ = Store.InitializeAsync();
    }
}
