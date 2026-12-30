using System.Security.Cryptography;
using System.Text.Json;
using NcmeshCore;
using Xunit;

namespace NcmeshCore.Tests;

public sealed class NcmeshCoreTests
{
    private sealed class MockPipeTransport : INamedPipeTransport
    {
        private readonly Func<string, CancellationToken, Task<string>> _handler;
        public List<string> SentRequests { get; } = [];

        public MockPipeTransport(Func<string, CancellationToken, Task<string>> handler)
        {
            _handler = handler;
        }

        public async Task<string> SendRequestAsync(string requestJson, CancellationToken ct = default)
        {
            SentRequests.Add(requestJson);
            return await _handler(requestJson, ct).ConfigureAwait(false);
        }
    }

    [Fact]
    public async Task LiveFfiBridgeLifecycleIdentitiesAndBackupRoundTrip()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ncmesh-win-ffi-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var hostCidrs = VpnFfiBridge.ProbeHostOccupiedCidrs();
            Assert.NotNull(hostCidrs);

            using var bridge = new VpnFfiBridge(
                stateDir: tempDir,
                nodeName: "win-test",
                listenAddr: "127.0.0.1:0",
                useDefaultRelays: false,
                relayOnly: false,
                extraOccupiedCidrs: hostCidrs);

            await bridge.StartAsync();

            var snap = await bridge.GetSnapshotAsync("default");
            Assert.True(snap.Running);
            Assert.False(string.IsNullOrWhiteSpace(snap.Local.NodeId));
            Assert.Contains(".mesh", snap.Local.Fqdn);
            Assert.Contains("iphlpapi", snap.AddressSpaceProbeSource, StringComparison.OrdinalIgnoreCase);

            // Share URI + redacted preview
            var shareUri = await bridge.ShareUriAsync("default", permanentPrivate: true, includeRelays: false, includeDirect: false);
            Assert.StartsWith("ncmesh://", shareUri, StringComparison.Ordinal);

            var preview = VpnFfiBridge.ParseUriPreview(shareUri);
            Assert.True(preview.Valid);
            Assert.True(preview.IsPermanentPrivate);
            Assert.NotEqual(shareUri, preview.RedactedUri);

            var baseUri = shareUri.Split('#', 2)[0];
            var secretQueryPreview = VpnFfiBridge.ParseUriPreview(baseUri + "?relay=198.51.100.1:443&token=topsecret");
            Assert.DoesNotContain("topsecret", secretQueryPreview.RedactedUri ?? string.Empty, StringComparison.Ordinal);

            // Toggle settings
            await bridge.SetRelayOnlyAsync("default", true);
            await bridge.SetCommunityRelaysEnabledAsync("default", true);
            var toggled = await bridge.GetSnapshotAsync("default");
            Assert.True(toggled.RelayOnly);
            Assert.True(toggled.CommunityRelaysEnabled);

            // Multi-identity lifecycle
            var idsAfterCreate = await bridge.CreateIdentityAsync("work", ephemeral: false, autoStart: true);
            Assert.Contains(idsAfterCreate.Identities, i => i.Id == "work" && i.Running);

            var backup = await bridge.ExportIdentityBackupAsync("work", "correct-horse-battery");
            Assert.True(backup.Ok);
            Assert.Contains("BEGIN NCMESH ENCRYPTED IDENTITY", backup.Armored ?? string.Empty, StringComparison.Ordinal);

            var badImport = await bridge.ImportIdentityBackupAsync("work", backup.Armored!, "wrong-passphrase");
            Assert.False(badImport.Ok);

            var idsAfterDelete = await bridge.DeleteIdentityAsync("work");
            Assert.DoesNotContain(idsAfterDelete.Identities, i => i.Id == "work");

            var diag = await bridge.GetDiagnosticsAsync("default");
            Assert.Contains("ncmesh-vpn-core", diag, StringComparison.Ordinal);
            Assert.DoesNotContain("topsecret", diag, StringComparison.Ordinal);

            await bridge.StopAsync();
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
            }
        }
    }

    [Fact]
    public async Task NamedPipeIpcClientEncodesActionsDecodesRepliesAndSurfacesErrors()
    {
        var transport = new MockPipeTransport((req, _) =>
        {
            using var doc = JsonDocument.Parse(req);
            var action = doc.RootElement.GetProperty("action").GetString();
            return action switch
            {
                "list_tunnels" => Task.FromResult(
                    """{"ok":true,"tunnels":[{"interface":"ncmesh0","interface_luid":42,"state_dir":"C:\\ProgramData\\ncmesh","running":true,"local_overlay_ipv6":"fd00::1","overlay_ipv6_prefix":"fd00::/16","split_dns_enabled":true,"split_dns_domain":"mesh","probe_source":"iphlpapi"}]}"""),
                "share_uri" => Task.FromResult("""{"ok":true,"uri":"ncmesh://abc123"}"""),
                "remove_peer" => Task.FromResult("""{"ok":false,"error":"peer not found"}"""),
                _ => Task.FromResult("""{"ok":true}"""),
            };
        });

        var client = new NamedPipeIpcClient(transport);
        var tunnels = await client.ListTunnelsAsync();
        Assert.Single(tunnels);
        Assert.Equal("ncmesh0", tunnels[0].Interface);

        var uri = await client.ShareUriAsync("default", true, true, false);
        Assert.Equal("ncmesh://abc123", uri);

        var err = await Assert.ThrowsAsync<NamedPipeIpcException>(
            () => client.RemovePeerAsync("default", "missing"));
        Assert.Contains("peer not found", err.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task NamedPipeIpcClientRejectsOversizedResponses()
    {
        var tinySettings = new NcmeshSettings
        {
            Ipc = new NcmeshSettings.IpcSettings { MaxResponseBytes = 64 },
        };
        var transport = new MockPipeTransport((_, _) => Task.FromResult(new string('a', 128)));
        var client = new NamedPipeIpcClient(transport, tinySettings);

        await Assert.ThrowsAsync<NamedPipeIpcException>(() => client.ListTunnelsAsync());
    }

    [Fact]
    public void DpapiSeedStoreProtectsUnprotectsAndRejectsTampering()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ncmesh-dpapi-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new DpapiSeedStore();
            var seed = RandomNumberGenerator.GetBytes(32);
            store.SaveProtectedSeedFile(tempDir, seed);

            var restored = store.LoadProtectedSeedFile(tempDir);
            Assert.NotNull(restored);
            Assert.Equal(seed, restored);

            // Tamper with protected blob -> CryptographicException
            var blobPath = Path.Combine(tempDir, NcmeshSettings.Standard.Storage.SeedVaultFileName);
            var raw = File.ReadAllBytes(blobPath);
            raw[^1] ^= 0xFF;
            File.WriteAllBytes(blobPath, raw);

            Assert.Throws<CryptographicException>(() => store.LoadProtectedSeedFile(tempDir));
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
            }
        }
    }

    private sealed class FailingDpapiBackend : IDpapiSeedBackend
    {
        public byte[] Protect(byte[] plaintext, byte[] entropy) =>
            throw new CryptographicException("DPAPI unavailable");

        public byte[] Unprotect(byte[] ciphertext, byte[] entropy) =>
            throw new CryptographicException("DPAPI unavailable");
    }

    [Fact]
    public async Task DpapiLifecycleSealsWipesPlaintextAtRestAndRestoresExactNodeId()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"ncmesh-dpapi-live-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var store = new DpapiSeedStore();
            var rawSeedFile = NcmeshSettings.Standard.Storage.RawSeedFileName;
            var vaultFile = Path.Combine(tempDir, NcmeshSettings.Standard.Storage.SeedVaultFileName);

            // 1. Fresh start: prepare runtime dir -> start engine -> seal -> stop & wipe plaintext.
            var prep1 = store.PrepareRuntimeSeedDir(tempDir);
            Assert.True(prep1.ManagedTransientDir);
            Assert.True(prep1.Posture.IsDpapiProtected);

            string originalNodeId;
            using (var bridge1 = new VpnFfiBridge(
                stateDir: tempDir,
                seedDir: prep1.SeedDir,
                nodeName: "dpapi-test",
                listenAddr: "127.0.0.1:0",
                useDefaultRelays: false,
                relayOnly: false))
            {
                await bridge1.StartAsync();
                var sealedPosture = store.SealMasterSeedFromRuntime(tempDir, prep1.SeedDir);
                Assert.True(sealedPosture.IsDpapiProtected);
                originalNodeId = (await bridge1.GetSnapshotAsync("default")).Local.NodeId;
                Assert.False(string.IsNullOrWhiteSpace(originalNodeId));
                await bridge1.StopAsync();
            }

            store.WipeRuntimeSeed(tempDir, prep1.SeedDir, prep1.ManagedTransientDir);
            Assert.True(File.Exists(vaultFile));
            Assert.False(File.Exists(Path.Combine(prep1.SeedDir, rawSeedFile)));
            Assert.False(File.Exists(Path.Combine(tempDir, rawSeedFile)));

            // 2. Restart: hydrate from seed.dpapi and verify exact same NodeId.
            var prep2 = store.PrepareRuntimeSeedDir(tempDir);
            Assert.True(prep2.Posture.IsDpapiProtected);
            using (var bridge2 = new VpnFfiBridge(
                stateDir: tempDir,
                seedDir: prep2.SeedDir,
                nodeName: "dpapi-test",
                listenAddr: "127.0.0.1:0",
                useDefaultRelays: false,
                relayOnly: false))
            {
                await bridge2.StartAsync();
                var restoredNodeId = (await bridge2.GetSnapshotAsync("default")).Local.NodeId;
                Assert.Equal(originalNodeId, restoredNodeId);
                await bridge2.StopAsync();
            }
            store.WipeRuntimeSeed(tempDir, prep2.SeedDir, prep2.ManagedTransientDir);

            // 3. Failing DPAPI backend falls back honestly and NEVER claims DPAPI.
            var fallbackDir = Path.Combine(tempDir, "fallback");
            Directory.CreateDirectory(fallbackDir);
            var failingStore = new DpapiSeedStore(backend: new FailingDpapiBackend());
            var fallbackPrep = failingStore.PrepareRuntimeSeedDir(fallbackDir);
            Assert.False(fallbackPrep.ManagedTransientDir);
            Assert.False(fallbackPrep.Posture.IsDpapiProtected);
            Assert.DoesNotContain("Windows DPAPI", fallbackPrep.Posture.DisplayLabel, StringComparison.Ordinal);
        }
        finally
        {
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch
            {
            }
        }
    }
}
