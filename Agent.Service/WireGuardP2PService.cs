using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Agent.Service;

/// <summary>
/// Pure C# RFC 5389 STUN client + WireGuard manager for zero-server-load P2P IP/Subnet tunneling.
/// </summary>
public static class WireGuardHelper
{
    public const string TunnelName = "rmm_p2p";
    private const string WgDir = @"C:\Program Files\WireGuard";
    public static string WgExe => Path.Combine(WgDir, "wg.exe");
    public static string WireGuardExe => Path.Combine(WgDir, "wireguard.exe");

    public static async Task EnsureInstalledAsync(ILogger log = null)
    {
        if (File.Exists(WgExe) && File.Exists(WireGuardExe)) return;

        string msiPath = Path.Combine(AppContext.BaseDirectory, "wireguard-amd64.msi");
        if (!File.Exists(msiPath))
        {
            throw new FileNotFoundException("WireGuard is not installed and wireguard-amd64.msi was not found next to Agent.Service.exe.");
        }

        log?.LogInformation("Installing WireGuard silently from {Path}...", msiPath);
        Console.WriteLine("[*] Installing WireGuard driver (one-time silent setup)...");
        var psi = new ProcessStartInfo
        {
            FileName = "msiexec.exe",
            Arguments = $"/i \"{msiPath}\" /qn /norestart DO_NOT_LAUNCH=1",
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var proc = Process.Start(psi);
        if (proc != null)
        {
            await Task.Run(() => proc.WaitForExit(120000)).ConfigureAwait(false);
        }

        if (!File.Exists(WgExe) || !File.Exists(WireGuardExe))
        {
            throw new InvalidOperationException("WireGuard silent installation did not complete. Ensure Agent runs as Administrator.");
        }
    }

    public static (string PrivateKey, string PublicKey) GenerateKeyPair()
    {
        string priv = RunProcess(WgExe, "genkey", null).Trim();
        string pub = RunProcess(WgExe, "pubkey", priv + "\n").Trim();
        return (priv, pub);
    }

    public static string GetConfigPath()
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "EndpointMonitoringAgent", "wg");
        if (!Directory.Exists(dir)) Directory.CreateDirectory(dir);
        return Path.Combine(dir, $"{TunnelName}.conf");
    }

    public static void StartTunnel(string configContent)
    {
        StopTunnel();
        string confPath = GetConfigPath();
        File.WriteAllText(confPath, configContent, Encoding.ASCII);
        RunProcess(WireGuardExe, $"/installtunnelservice \"{confPath}\"", null);
    }

    public static void StopTunnel()
    {
        try
        {
            RunProcess(WireGuardExe, $"/uninstalltunnelservice {TunnelName}", null);
        }
        catch { }
    }

    public static void AddOrUpdatePeer(string peerPublicKey, string allowedIps, string endpoint = null)
    {
        var args = new StringBuilder($"set {TunnelName} peer {peerPublicKey} allowed-ips {allowedIps} persistent-keepalive 15");
        if (!string.IsNullOrWhiteSpace(endpoint))
        {
            args.Append($" endpoint {endpoint}");
        }
        RunProcess(WgExe, args.ToString(), null);
    }

    public static void ConfigureWindowsNat(bool enable, ILogger log = null)
    {
        try
        {
            string script = enable
                ? "Set-NetIPInterface -Forwarding Enabled -ErrorAction SilentlyContinue; " +
                  "Remove-NetNat -Name 'RmmP2pNat' -Confirm:$false -ErrorAction SilentlyContinue; " +
                  "New-NetNat -Name 'RmmP2pNat' -InternalIPInterfaceAddressPrefix '10.200.0.0/24' -ErrorAction SilentlyContinue | Out-Null"
                : "Remove-NetNat -Name 'RmmP2pNat' -Confirm:$false -ErrorAction SilentlyContinue";

            RunProcess("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{script}\"", null);
        }
        catch (Exception ex)
        {
            log?.LogDebug(ex, "ConfigureWindowsNat notice: {Msg}", ex.Message);
        }
    }

    public static async Task<List<string>> DiscoverEndpointsAsync(int localUdpPort)
    {
        var endpoints = new List<string>();
        string stunEp = await ProbeStunAsync(localUdpPort, "stun.l.google.com", 19302).ConfigureAwait(false)
                     ?? await ProbeStunAsync(localUdpPort, "stun.cloudflare.com", 3478).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(stunEp))
        {
            endpoints.Add(stunEp);
        }

        foreach (var ip in GetLocalIpv4Addresses())
        {
            string localEp = $"{ip}:{localUdpPort}";
            if (!endpoints.Contains(localEp)) endpoints.Add(localEp);
        }
        return endpoints;
    }

    private static async Task<string> ProbeStunAsync(int localUdpPort, string stunHost, int stunPort)
    {
        try
        {
            using var udp = new UdpClient(localUdpPort);
            udp.Client.ReceiveTimeout = 2000;

            var txId = new byte[12];
            using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(txId); }

            // RFC 5389 STUN Binding Request (20 bytes)
            var req = new byte[20];
            req[0] = 0x00; req[1] = 0x01; // Binding Request
            req[2] = 0x00; req[3] = 0x00; // Length 0
            req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42; // Magic Cookie
            Buffer.BlockCopy(txId, 0, req, 8, 12);

            var addrs = await Dns.GetHostAddressesAsync(stunHost).ConfigureAwait(false);
            var ipv4 = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork);
            if (ipv4 == null) return null;

            await udp.SendAsync(req, req.Length, new IPEndPoint(ipv4, stunPort)).ConfigureAwait(false);

            var recvTask = udp.ReceiveAsync();
            if (await Task.WhenAny(recvTask, Task.Delay(2000)).ConfigureAwait(false) != recvTask)
            {
                return null;
            }

            byte[] resp = recvTask.Result.Buffer;
            if (resp.Length < 20) return null;

            int pos = 20;
            while (pos + 4 <= resp.Length)
            {
                int attrType = (resp[pos] << 8) | resp[pos + 1];
                int attrLen = (resp[pos + 2] << 8) | resp[pos + 3];
                pos += 4;
                if (pos + attrLen > resp.Length) break;

                // XOR-MAPPED-ADDRESS (0x0020) or MAPPED-ADDRESS (0x0001)
                if ((attrType == 0x0020 || attrType == 0x0001) && attrLen >= 8 && resp[pos + 1] == 0x01)
                {
                    int port = (resp[pos + 2] << 8) | resp[pos + 3];
                    var ipBytes = new byte[4];
                    Buffer.BlockCopy(resp, pos + 4, ipBytes, 0, 4);

                    if (attrType == 0x0020)
                    {
                        port ^= 0x2112;
                        ipBytes[0] ^= 0x21;
                        ipBytes[1] ^= 0x12;
                        ipBytes[2] ^= 0xA4;
                        ipBytes[3] ^= 0x42;
                    }

                    return $"{new IPAddress(ipBytes)}:{port}";
                }

                pos += (attrLen + 3) & ~3; // 4-byte padded
            }
        }
        catch { }
        return null;
    }

    private static List<string> GetLocalIpv4Addresses()
    {
        var ips = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.Name.IndexOf(TunnelName, StringComparison.OrdinalIgnoreCase) >= 0) continue;
                foreach (var addr in ni.GetIPProperties().UnicastAddresses)
                {
                    if (addr.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        string ipStr = addr.Address.ToString();
                        if (!ipStr.StartsWith("127.") && !ipStr.StartsWith("169.254.")) ips.Add(ipStr);
                    }
                }
            }
        }
        catch { }
        return ips;
    }

    private static string RunProcess(string fileName, string args, string stdin)
    {
        var psi = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = args,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = stdin != null,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var proc = Process.Start(psi);
        if (proc == null) return "";
        if (stdin != null)
        {
            proc.StandardInput.Write(stdin);
            proc.StandardInput.Close();
        }
        string stdout = proc.StandardOutput.ReadToEnd();
        proc.WaitForExit(15000);
        return stdout;
    }
}

/// <summary>
/// Runs on Laptop B (Target) inside RemoteExecutionService.
/// </summary>
public sealed class WireGuardP2PServer
{
    public const int ListenPort = 51820;

    private readonly HttpClient _http;
    private readonly Uri _baseUri;
    private readonly ILogger _log;

    private string _activeLinkId;
    private string _bPrivateKey;
    private string _bPublicKey;
    private string _configuredAPubKey;
    private bool _isSettingUp;

    public WireGuardP2PServer(HttpClient http, Uri baseUri, ILogger log)
    {
        _http = http;
        _baseUri = baseUri;
        _log = log;
    }

    public void SyncLinks(string deviceId, string secret, JsonElement linksElem, CancellationToken ct)
    {
        if (linksElem.ValueKind != JsonValueKind.Array || linksElem.GetArrayLength() == 0)
        {
            if (_activeLinkId != null)
            {
                _log.LogInformation("Stopping WireGuard P2P link {Id}", _activeLinkId);
                _activeLinkId = null;
                _configuredAPubKey = null;
                WireGuardHelper.StopTunnel();
                WireGuardHelper.ConfigureWindowsNat(false, _log);
            }
            return;
        }

        var item = linksElem[0];
        string linkId = item.GetProperty("link_id").GetString();
        string status = item.TryGetProperty("status", out var st) ? st.GetString() : "pending";
        string aPubKey = item.TryGetProperty("a_public_key", out var apk) && apk.ValueKind == JsonValueKind.String ? apk.GetString() : null;
        string aEndpoint = null;
        if (item.TryGetProperty("a_endpoints", out var aeps) && aeps.ValueKind == JsonValueKind.Array && aeps.GetArrayLength() > 0)
        {
            aEndpoint = aeps[0].GetString();
        }

        if (status == "closed") return;

        if (_activeLinkId != linkId && !_isSettingUp)
        {
            _isSettingUp = true;
            _ = Task.Run(async () =>
            {
                try
                {
                    await SetupBAsync(deviceId, secret, linkId, ct).ConfigureAwait(false);
                    _activeLinkId = linkId;
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "WireGuard P2P setup failed for {Id}: {Msg}", linkId, ex.Message);
                    await ReportHandshakeAsync(deviceId, secret, linkId, "", new List<string>(), ex.Message, ct).ConfigureAwait(false);
                }
                finally
                {
                    _isSettingUp = false;
                }
            }, ct);
        }
        else if (_activeLinkId == linkId && !string.IsNullOrEmpty(aPubKey) && _configuredAPubKey != aPubKey)
        {
            try
            {
                _log.LogInformation("Adding Laptop A peer {Key} to WireGuard tunnel {Id}", aPubKey, linkId);
                WireGuardHelper.AddOrUpdatePeer(aPubKey, "10.200.0.2/32", aEndpoint);
                _configuredAPubKey = aPubKey;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Failed to add WireGuard peer: {Msg}", ex.Message);
            }
        }
    }

    private async Task SetupBAsync(string deviceId, string secret, string linkId, CancellationToken ct)
    {
        await WireGuardHelper.EnsureInstalledAsync(_log).ConfigureAwait(false);
        (_bPrivateKey, _bPublicKey) = WireGuardHelper.GenerateKeyPair();
        var endpoints = await WireGuardHelper.DiscoverEndpointsAsync(ListenPort).ConfigureAwait(false);

        string conf =
            $"[Interface]\n" +
            $"PrivateKey = {_bPrivateKey}\n" +
            $"Address = 10.200.0.1/24\n" +
            $"ListenPort = {ListenPort}\n";

        WireGuardHelper.StartTunnel(conf);
        WireGuardHelper.ConfigureWindowsNat(true, _log);

        await ReportHandshakeAsync(deviceId, secret, linkId, _bPublicKey, endpoints, null, ct).ConfigureAwait(false);
        _log.LogInformation("WireGuard P2P Server ready for {Id} ({Endpoints})", linkId, string.Join(", ", endpoints));
    }

    private async Task ReportHandshakeAsync(string deviceId, string secret, string linkId, string pubKey, List<string> endpoints, string err, CancellationToken ct)
    {
        try
        {
            var url = new Uri(_baseUri, $"api/v1/devices/{Uri.EscapeDataString(deviceId)}/p2p/{Uri.EscapeDataString(linkId)}/b-handshake");
            using var req = new HttpRequestMessage(HttpMethod.Post, url);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
            req.Content = new StringContent(JsonSerializer.Serialize(new
            {
                publicKey = pubKey,
                endpoints = endpoints,
                lastError = err
            }), Encoding.UTF8, "application/json");
            await _http.SendAsync(req, ct).ConfigureAwait(false);
        }
        catch { }
    }
}

/// <summary>
/// Runs on Laptop A (Client) via: Agent.Service.exe --connect &lt;linkId&gt; --token &lt;clientSecret&gt;
/// </summary>
public static class WireGuardP2PClient
{
    public const int ListenPort = 51821;

    public static async Task<int> RunAsync(Uri baseUri, string linkId, string clientSecret, CancellationToken ct)
    {
        try
        {
            await WireGuardHelper.EnsureInstalledAsync().ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }

        var (aPriv, aPub) = WireGuardHelper.GenerateKeyPair();
        Console.WriteLine("[*] Discovering STUN public endpoint...");
        var aEndpoints = await WireGuardHelper.DiscoverEndpointsAsync(ListenPort).ConfigureAwait(false);
        Console.WriteLine($"[*] Local handles: {string.Join(", ", aEndpoints)}");

        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        var handshakeUrl = new Uri(baseUri, $"api/v1/p2p/{Uri.EscapeDataString(linkId)}/a-handshake");

        string bPub = null;
        string targetSubnet = null;
        var bEndpoints = new List<string>();

        Console.WriteLine($"[*] Exchanging 1 KB WireGuard handshake with {baseUri}...");
        for (int attempt = 0; attempt < 15 && !ct.IsCancellationRequested; attempt++)
        {
            using var req = new HttpRequestMessage(HttpMethod.Post, handshakeUrl);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", clientSecret);
            req.Content = new StringContent(JsonSerializer.Serialize(new
            {
                publicKey = aPub,
                endpoints = aEndpoints
            }), Encoding.UTF8, "application/json");

            using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                Console.Error.WriteLine($"[ERROR] Handshake failed ({(int)resp.StatusCode}): {await resp.Content.ReadAsStringAsync().ConfigureAwait(false)}");
                return 1;
            }

            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync().ConfigureAwait(false));
            var root = doc.RootElement;
            string status = root.TryGetProperty("status", out var st) ? st.GetString() : "";
            if (status == "closed")
            {
                Console.Error.WriteLine("[ERROR] This P2P link has been closed.");
                return 1;
            }

            targetSubnet = root.TryGetProperty("targetSubnet", out var ts) ? ts.GetString() : null;
            bPub = root.TryGetProperty("bPublicKey", out var bp) && bp.ValueKind == JsonValueKind.String ? bp.GetString() : null;
            if (root.TryGetProperty("bEndpoints", out var be) && be.ValueKind == JsonValueKind.Array)
            {
                bEndpoints.Clear();
                foreach (var e in be.EnumerateArray())
                {
                    var s = e.GetString();
                    if (!string.IsNullOrEmpty(s)) bEndpoints.Add(s);
                }
            }

            if (!string.IsNullOrEmpty(bPub) && bEndpoints.Count > 0) break;
            if (attempt == 0) Console.WriteLine("[*] Waiting for Laptop B to publish its WireGuard handle...");
            await Task.Delay(1500, ct).ConfigureAwait(false);
        }

        if (string.IsNullOrEmpty(bPub) || bEndpoints.Count == 0)
        {
            Console.Error.WriteLine("[ERROR] Timed out waiting for Laptop B's WireGuard handle.");
            return 1;
        }

        string chosenEndpoint = bEndpoints[0];
        string cleanIp = (targetSubnet ?? "").Split('/')[0];

        string conf =
            $"[Interface]\n" +
            $"PrivateKey = {aPriv}\n" +
            $"Address = 10.200.0.2/24\n" +
            $"ListenPort = {ListenPort}\n\n" +
            $"[Peer]\n" +
            $"PublicKey = {bPub}\n" +
            $"AllowedIPs = 10.200.0.1/32, {targetSubnet}\n" +
            $"Endpoint = {chosenEndpoint}\n" +
            $"PersistentKeepalive = 15\n";

        WireGuardHelper.StartTunnel(conf);

        Console.WriteLine("====================================================================");
        Console.WriteLine("  [OK] Direct P2P WireGuard Tunnel Active! (0 Server Load)");
        Console.WriteLine($"  Peer Endpoint:  {chosenEndpoint}");
        Console.WriteLine($"  Routed Target:  {targetSubnet} (All TCP/UDP Ports & Ping)");
        Console.WriteLine($"  Test now:       ping {cleanIp}");
        Console.WriteLine($"  Or point your software directly to: {cleanIp}");
        Console.WriteLine("  Press Ctrl+C to disconnect and remove the virtual route.");
        Console.WriteLine("====================================================================");

        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(1000, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            Console.WriteLine("\n[*] Disconnecting WireGuard P2P tunnel...");
            WireGuardHelper.StopTunnel();
        }

        return 0;
    }
}
