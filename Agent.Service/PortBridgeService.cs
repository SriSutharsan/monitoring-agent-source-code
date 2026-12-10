using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Agent.Service;

/// <summary>
/// Manages remote hardware port bridges on Laptop B (Target) and Laptop A (Client --bridge).
/// Supports direct P2P TCP (0 server load) with automatic HTTPS relay fallback through rmm.voyagermarine.online.
/// </summary>
public sealed class PortBridgeServer
{
    public const int P2P_BRIDGE_PORT = 44381;

    private readonly HttpClient _http;
    private readonly Uri _baseUri;
    private readonly ILogger _log;
    private readonly ConcurrentDictionary<string, ActiveTunnel> _tunnels = new();
    private TcpListener _p2pTcpListener;
    private readonly object _listenerLock = new();

    private sealed class ActiveTunnel
    {
        public string TunnelId;
        public string TargetIp;
        public int TargetPort;
        public CancellationTokenSource Cts;
        public readonly ConcurrentDictionary<string, RelaySocket> RelaySockets = new();
    }

    private sealed class RelaySocket
    {
        public TcpClient Client;
        public NetworkStream Stream;
        public readonly ConcurrentQueue<object> Outgoing = new();
    }

    public PortBridgeServer(HttpClient http, Uri baseUri, ILogger log)
    {
        _http = http;
        _baseUri = baseUri;
        _log = log;
    }

    public void SyncTunnels(string deviceId, string secret, JsonElement tunnelsElem, CancellationToken appCt)
    {
        var activeIds = new HashSet<string>();

        if (tunnelsElem.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in tunnelsElem.EnumerateArray())
            {
                string tunnelId = item.GetProperty("tunnel_id").GetString();
                string targetIp = item.GetProperty("target_ip").GetString();
                int targetPort = item.GetProperty("target_port").ValueKind == JsonValueKind.Number
                    ? item.GetProperty("target_port").GetInt32()
                    : int.Parse(item.GetProperty("target_port").GetString() ?? "0");
                string status = item.TryGetProperty("status", out var st) ? st.GetString() : "pending";

                if (status == "closed" || string.IsNullOrEmpty(tunnelId) || targetPort <= 0) continue;
                activeIds.Add(tunnelId);

                if (!_tunnels.ContainsKey(tunnelId))
                {
                    EnsureP2pTcpListener(appCt);
                    var cts = CancellationTokenSource.CreateLinkedTokenSource(appCt);
                    var t = new ActiveTunnel
                    {
                        TunnelId = tunnelId,
                        TargetIp = targetIp,
                        TargetPort = targetPort,
                        Cts = cts
                    };
                    if (_tunnels.TryAdd(tunnelId, t))
                    {
                        _log.LogInformation("Starting Port Bridge {Id} -> {Ip}:{Port}", tunnelId, targetIp, targetPort);
                        _ = Task.Run(() => RunTunnelWorkerAsync(deviceId, secret, t, cts.Token), cts.Token);
                    }
                }
            }
        }

        // Stop any tunnels that are no longer active
        foreach (var existingId in _tunnels.Keys.ToList())
        {
            if (!activeIds.Contains(existingId) && _tunnels.TryRemove(existingId, out var removed))
            {
                _log.LogInformation("Stopping Port Bridge {Id}", existingId);
                try { removed.Cts.Cancel(); } catch { }
                foreach (var rs in removed.RelaySockets.Values)
                {
                    try { rs.Client?.Close(); } catch { }
                }
            }
        }

        if (_tunnels.IsEmpty)
        {
            StopP2pTcpListener();
        }
    }

    private void EnsureP2pTcpListener(CancellationToken ct)
    {
        lock (_listenerLock)
        {
            if (_p2pTcpListener != null) return;
            try
            {
                _p2pTcpListener = new TcpListener(IPAddress.Any, P2P_BRIDGE_PORT);
                _p2pTcpListener.Start();
                _ = Task.Run(() => AcceptP2pClientsLoopAsync(_p2pTcpListener, ct), ct);
                _log.LogInformation("Port Bridge P2P TCP listener started on port {Port}", P2P_BRIDGE_PORT);
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Could not bind Port Bridge P2P TCP port {Port}: {Msg}", P2P_BRIDGE_PORT, ex.Message);
            }
        }
    }

    private void StopP2pTcpListener()
    {
        lock (_listenerLock)
        {
            if (_p2pTcpListener == null) return;
            try { _p2pTcpListener.Stop(); } catch { }
            _p2pTcpListener = null;
        }
    }

    private async Task AcceptP2pClientsLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                _ = Task.Run(() => HandleP2pClientAsync(client, ct), ct);
            }
            catch { break; }
        }
    }

    private async Task HandleP2pClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                var stream = client.GetStream();
                // Read 1-line header: "BRIDGE <tunnelId>\n"
                var lineBuf = new List<byte>();
                var one = new byte[1];
                while (lineBuf.Count < 256)
                {
                    int n = await stream.ReadAsync(one, 0, 1, ct).ConfigureAwait(false);
                    if (n <= 0) return;
                    if (one[0] == (byte)'\n') break;
                    lineBuf.Add(one[0]);
                }

                string line = Encoding.ASCII.GetString(lineBuf.ToArray()).Trim();
                var parts = line.Split(' ');
                if (parts.Length != 2 || parts[0] != "BRIDGE" || !_tunnels.TryGetValue(parts[1], out var tunnel))
                {
                    byte[] err = Encoding.ASCII.GetBytes("ERR\n");
                    await stream.WriteAsync(err, 0, err.Length, ct).ConfigureAwait(false);
                    return;
                }

                using var target = new TcpClient();
                target.NoDelay = true;
                await target.ConnectAsync(tunnel.TargetIp, tunnel.TargetPort).ConfigureAwait(false);

                byte[] ok = Encoding.ASCII.GetBytes("OK\n");
                await stream.WriteAsync(ok, 0, ok.Length, ct).ConfigureAwait(false);

                var targetStream = target.GetStream();
                await Task.WhenAny(
                    stream.CopyToAsync(targetStream, 16384, ct),
                    targetStream.CopyToAsync(stream, 16384, ct)
                ).ConfigureAwait(false);
            }
            catch { }
        }
    }

    private async Task RunTunnelWorkerAsync(string deviceId, string secret, ActiveTunnel tunnel, CancellationToken ct)
    {
        // 1. Register P2P endpoints with mediator
        try
        {
            var ips = GetLocalIpv4Addresses();
            var endpoints = ips.Select(ip => $"{ip}:{P2P_BRIDGE_PORT}").ToList();

            var regUrl = new Uri(_baseUri, $"api/v1/devices/{Uri.EscapeDataString(deviceId)}/tunnels/{Uri.EscapeDataString(tunnel.TunnelId)}/register-handle");
            using var req = new HttpRequestMessage(HttpMethod.Post, regUrl);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
            req.Content = new StringContent(JsonSerializer.Serialize(new
            {
                status = "active",
                p2pEndpoints = endpoints
            }), Encoding.UTF8, "application/json");
            await _http.SendAsync(req, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            _log.LogDebug(ex, "Failed to register handle for tunnel {Id}", tunnel.TunnelId);
        }

        // 2. HTTPS Relay: 1 Long-Poll Receiver + 1 Instant Push Sender (zero packet loss)
        var relayRecvUrl = new Uri(_baseUri, $"api/v1/devices/{Uri.EscapeDataString(deviceId)}/tunnels/{Uri.EscapeDataString(tunnel.TunnelId)}/relay");
        var relayPushUrl = new Uri(_baseUri, $"api/v1/devices/{Uri.EscapeDataString(deviceId)}/tunnels/{Uri.EscapeDataString(tunnel.TunnelId)}/relay?wait=0");

        var pushTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var batch = new List<object>();
                foreach (var rs in tunnel.RelaySockets.Values)
                {
                    while (rs.Outgoing.TryDequeue(out var pkt)) batch.Add(pkt);
                }

                if (batch.Count > 0)
                {
                    bool sent = false;
                    for (int retry = 0; retry < 3 && !sent && !ct.IsCancellationRequested; retry++)
                    {
                        try
                        {
                            using var req = new HttpRequestMessage(HttpMethod.Post, relayPushUrl);
                            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
                            req.Content = new StringContent(JsonSerializer.Serialize(new { packets = batch }), Encoding.UTF8, "application/json");
                            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
                            if (resp.IsSuccessStatusCode) sent = true;
                        }
                        catch { }
                        if (!sent) await Task.Delay(50, ct).ConfigureAwait(false);
                    }
                }
                else
                {
                    await Task.Delay(10, ct).ConfigureAwait(false);
                }
            }
        }, ct);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, relayRecvUrl);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", secret);
                req.Content = new StringContent("{\"packets\":[]}", Encoding.UTF8, "application/json");

                using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                {
                    var json = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);
                    using var doc = JsonDocument.Parse(json);
                    var root = doc.RootElement;

                    if (root.TryGetProperty("status", out var st) && st.GetString() == "closed")
                    {
                        break;
                    }

                    if (root.TryGetProperty("packets", out var pkts) && pkts.ValueKind == JsonValueKind.Array && pkts.GetArrayLength() > 0)
                    {
                        foreach (var pkt in pkts.EnumerateArray())
                        {
                            string connId = pkt.GetProperty("connId").GetString();
                            string evType = pkt.GetProperty("eventType").GetString();
                            string b64 = pkt.TryGetProperty("payloadB64", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;
                            await HandleIncomingRelayPacketAsync(tunnel, connId, evType, b64, ct).ConfigureAwait(false);
                        }
                    }
                }
                else
                {
                    await Task.Delay(100, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "Tunnel relay error for {Id}", tunnel.TunnelId);
                try { await Task.Delay(200, ct).ConfigureAwait(false); } catch { break; }
            }
        }
        try { await pushTask.ConfigureAwait(false); } catch { }
    }

    private async Task HandleIncomingRelayPacketAsync(ActiveTunnel tunnel, string connId, string evType, string b64, CancellationToken ct)
    {
        if (evType == "open")
        {
            var rs = new RelaySocket();
            if (tunnel.RelaySockets.TryAdd(connId, rs))
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        rs.Client = new TcpClient { NoDelay = true };
                        await rs.Client.ConnectAsync(tunnel.TargetIp, tunnel.TargetPort).ConfigureAwait(false);
                        rs.Stream = rs.Client.GetStream();

                        var buf = new byte[16384];
                        while (!ct.IsCancellationRequested)
                        {
                            int n = await rs.Stream.ReadAsync(buf, 0, buf.Length, ct).ConfigureAwait(false);
                            if (n <= 0) break;
                            rs.Outgoing.Enqueue(new
                            {
                                connId = connId,
                                eventType = "data",
                                payloadB64 = Convert.ToBase64String(buf, 0, n)
                            });
                        }
                    }
                    catch { }
                    finally
                    {
                        rs.Outgoing.Enqueue(new { connId = connId, eventType = "close", payloadB64 = (string)null });
                        try { rs.Client?.Close(); } catch { }
                    }
                }, ct);
            }
        }
        else if (evType == "data" && !string.IsNullOrEmpty(b64))
        {
            if (tunnel.RelaySockets.TryGetValue(connId, out var rs))
            {
                // Wait briefly if socket is still connecting
                for (int i = 0; i < 20 && rs.Stream == null; i++)
                {
                    await Task.Delay(50, ct).ConfigureAwait(false);
                }
                if (rs.Stream != null)
                {
                    byte[] data = Convert.FromBase64String(b64);
                    await rs.Stream.WriteAsync(data, 0, data.Length, ct).ConfigureAwait(false);
                }
            }
        }
        else if (evType == "close")
        {
            if (tunnel.RelaySockets.TryRemove(connId, out var rs))
            {
                try { rs.Client?.Close(); } catch { }
            }
        }
    }

    private static List<string> GetLocalIpv4Addresses()
    {
        var ips = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                foreach (var addr in ni.GetIPProperties().UnicastAddresses)
                {
                    if (addr.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        string ipStr = addr.Address.ToString();
                        if (!ipStr.StartsWith("127.")) ips.Add(ipStr);
                    }
                }
            }
        }
        catch { }
        return ips;
    }
}

/// <summary>
/// Client runner executed on Laptop A via:
/// Agent.Service.exe --bridge &lt;tunnelId&gt; --token &lt;bridgeSecret&gt;
/// </summary>
public static class PortBridgeClient
{
    public static async Task<int> RunAsync(Uri baseUri, string tunnelId, string bridgeSecret, CancellationToken ct)
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(15) };
        var handshakeUrl = new Uri(baseUri, $"api/v1/tunnels/{Uri.EscapeDataString(tunnelId)}/handshake");

        Console.WriteLine($"[*] Connecting to mediator: {baseUri}");
        using var req = new HttpRequestMessage(HttpMethod.Get, handshakeUrl);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bridgeSecret);
        using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
        if (!resp.IsSuccessStatusCode)
        {
            Console.Error.WriteLine($"[ERROR] Handshake failed ({(int)resp.StatusCode}): {await resp.Content.ReadAsStringAsync().ConfigureAwait(false)}");
            return 1;
        }

        using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync().ConfigureAwait(false));
        var root = doc.RootElement;
        string targetIp = root.GetProperty("targetIp").GetString();
        int targetPort = root.GetProperty("targetPort").GetInt32();
        int localPort = root.GetProperty("localPort").GetInt32();

        var p2pEndpoints = new List<string>();
        if (root.TryGetProperty("p2pEndpoints", out var eps) && eps.ValueKind == JsonValueKind.Array)
        {
            foreach (var ep in eps.EnumerateArray())
            {
                var s = ep.GetString();
                if (!string.IsNullOrEmpty(s)) p2pEndpoints.Add(s);
            }
        }

        // Probe if direct P2P TCP endpoint is reachable
        string directEndpoint = await ProbeDirectEndpointAsync(p2pEndpoints).ConfigureAwait(false);

        bool boundTargetIp = false;
        if (!string.IsNullOrEmpty(targetIp) && targetIp != "127.0.0.1" && IPAddress.TryParse(targetIp, out _))
        {
            try
            {
                var (priv, _) = WireGuardHelper.GenerateKeyPair();
                WireGuardHelper.StartTunnel(priv, 51822, targetIp);
                boundTargetIp = true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[!] Could not bind {targetIp} locally (run as Administrator to use {targetIp}; falling back to 127.0.0.1): {ex.Message}");
            }
        }

        var listener = new TcpListener(boundTargetIp ? IPAddress.Any : IPAddress.Loopback, localPort);
        listener.Start();

        string activeIp = boundTargetIp ? targetIp : "127.0.0.1";
        Console.WriteLine("====================================================================");
        Console.WriteLine($"  [OK] Hardware Port Bridge Active!");
        Console.WriteLine($"  Mode:   {(directEndpoint != null ? $"P2P Direct ({directEndpoint}) - 0 Server Load" : "HTTPS Mediator Relay (NAT Traversal)")}");
        Console.WriteLine($"  Local:  {activeIp}:{localPort}  --->  Remote: {targetIp}:{targetPort}");
        Console.WriteLine($"  Point your software directly to IP: {activeIp}, Port: {localPort}");
        Console.WriteLine("  Press Ctrl+C to close the bridge.");
        Console.WriteLine("====================================================================");

        var relaySockets = new ConcurrentDictionary<string, TcpClient>();
        var relayStreams = new ConcurrentDictionary<string, NetworkStream>();
        var outgoingRelay = new ConcurrentQueue<object>();

        if (directEndpoint == null)
        {
            _ = Task.Run(() => RunClientRelayLoopAsync(http, baseUri, tunnelId, bridgeSecret, relaySockets, relayStreams, outgoingRelay, ct), ct);
        }

        while (!ct.IsCancellationRequested)
        {
            try
            {
                var localClient = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                if (directEndpoint != null)
                {
                    _ = Task.Run(() => PipeDirectP2pAsync(localClient, directEndpoint, tunnelId, ct), ct);
                }
                else
                {
                    _ = Task.Run(() => HandleRelayLocalClientAsync(localClient, relaySockets, relayStreams, outgoingRelay, ct), ct);
                }
            }
            catch { break; }
        }

        listener.Stop();
        if (boundTargetIp) WireGuardHelper.StopTunnel();
        return 0;
    }

    private static async Task<string> ProbeDirectEndpointAsync(List<string> endpoints)
    {
        foreach (var ep in endpoints)
        {
            try
            {
                var parts = ep.Split(':');
                if (parts.Length != 2) continue;
                using var probe = new TcpClient();
                var connectTask = probe.ConnectAsync(parts[0], int.Parse(parts[1]));
                if (await Task.WhenAny(connectTask, Task.Delay(900)).ConfigureAwait(false) == connectTask && probe.Connected)
                {
                    return ep;
                }
            }
            catch { }
        }
        return null;
    }

    private static async Task PipeDirectP2pAsync(TcpClient localClient, string endpoint, string tunnelId, CancellationToken ct)
    {
        using (localClient)
        {
            try
            {
                localClient.NoDelay = true;
                var parts = endpoint.Split(':');
                using var remote = new TcpClient { NoDelay = true };
                await remote.ConnectAsync(parts[0], int.Parse(parts[1])).ConfigureAwait(false);

                var remoteStream = remote.GetStream();
                byte[] hello = Encoding.ASCII.GetBytes($"BRIDGE {tunnelId}\n");
                await remoteStream.WriteAsync(hello, 0, hello.Length, ct).ConfigureAwait(false);

                var ackBuf = new byte[16];
                int n = await remoteStream.ReadAsync(ackBuf, 0, ackBuf.Length, ct).ConfigureAwait(false);
                if (n <= 0 || !Encoding.ASCII.GetString(ackBuf, 0, n).StartsWith("OK")) return;

                var localStream = localClient.GetStream();
                await Task.WhenAny(
                    localStream.CopyToAsync(remoteStream, 16384, ct),
                    remoteStream.CopyToAsync(localStream, 16384, ct)
                ).ConfigureAwait(false);
            }
            catch { }
        }
    }

    private static async Task HandleRelayLocalClientAsync(
        TcpClient localClient,
        ConcurrentDictionary<string, TcpClient> sockets,
        ConcurrentDictionary<string, NetworkStream> streams,
        ConcurrentQueue<object> outgoing,
        CancellationToken ct)
    {
        string connId = Guid.NewGuid().ToString("N").Substring(0, 12);
        Console.WriteLine($"[+] Software connected ({connId}) -> opening relay to Laptop B...");
        localClient.NoDelay = true;
        var stream = localClient.GetStream();
        sockets[connId] = localClient;
        streams[connId] = stream;
        outgoing.Enqueue(new { connId = connId, eventType = "open", payloadB64 = (string)null });

        try
        {
            var buf = new byte[16384];
            while (!ct.IsCancellationRequested)
            {
                int n = await stream.ReadAsync(buf, 0, buf.Length, ct).ConfigureAwait(false);
                if (n <= 0) break;
                outgoing.Enqueue(new
                {
                    connId = connId,
                    eventType = "data",
                    payloadB64 = Convert.ToBase64String(buf, 0, n)
                });
            }
        }
        catch { }
        finally
        {
            Console.WriteLine($"[-] Software disconnected ({connId})");
            outgoing.Enqueue(new { connId = connId, eventType = "close", payloadB64 = (string)null });
            sockets.TryRemove(connId, out _);
            streams.TryRemove(connId, out _);
            try { localClient.Close(); } catch { }
        }
    }

    private static async Task RunClientRelayLoopAsync(
        HttpClient http,
        Uri baseUri,
        string tunnelId,
        string bridgeSecret,
        ConcurrentDictionary<string, TcpClient> sockets,
        ConcurrentDictionary<string, NetworkStream> streams,
        ConcurrentQueue<object> outgoing,
        CancellationToken ct)
    {
        var relayRecvUrl = new Uri(baseUri, $"api/v1/tunnels/{Uri.EscapeDataString(tunnelId)}/relay");
        var relayPushUrl = new Uri(baseUri, $"api/v1/tunnels/{Uri.EscapeDataString(tunnelId)}/relay?wait=0");

        // Instant Push Sender (never drops packets on transient error)
        var pushTask = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                var batch = new List<object>();
                while (outgoing.TryDequeue(out var pkt)) batch.Add(pkt);

                if (batch.Count > 0)
                {
                    bool sent = false;
                    for (int retry = 0; retry < 3 && !sent && !ct.IsCancellationRequested; retry++)
                    {
                        try
                        {
                            using var req = new HttpRequestMessage(HttpMethod.Post, relayPushUrl);
                            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bridgeSecret);
                            req.Content = new StringContent(JsonSerializer.Serialize(new { packets = batch }), Encoding.UTF8, "application/json");
                            using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
                            if (resp.IsSuccessStatusCode) sent = true;
                        }
                        catch { }
                        if (!sent) await Task.Delay(50, ct).ConfigureAwait(false);
                    }
                }
                else
                {
                    await Task.Delay(10, ct).ConfigureAwait(false);
                }
            }
        }, ct);

        // Long-Poll Receiver (wakes immediately on incoming device packets)
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Post, relayRecvUrl);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bridgeSecret);
                req.Content = new StringContent("{\"packets\":[]}", Encoding.UTF8, "application/json");

                using var resp = await http.SendAsync(req, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                {
                    using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync().ConfigureAwait(false));
                    var root = doc.RootElement;
                    if (root.TryGetProperty("status", out var st) && st.GetString() == "closed")
                    {
                        Console.WriteLine("[*] Tunnel closed by dashboard.");
                        Environment.Exit(0);
                    }

                    if (root.TryGetProperty("packets", out var pkts) && pkts.ValueKind == JsonValueKind.Array && pkts.GetArrayLength() > 0)
                    {
                        foreach (var pkt in pkts.EnumerateArray())
                        {
                            string connId = pkt.GetProperty("connId").GetString();
                            string evType = pkt.GetProperty("eventType").GetString();
                            string b64 = pkt.TryGetProperty("payloadB64", out var p) && p.ValueKind == JsonValueKind.String ? p.GetString() : null;

                            if (evType == "data" && !string.IsNullOrEmpty(b64) && streams.TryGetValue(connId, out var s))
                            {
                                byte[] bytes = Convert.FromBase64String(b64);
                                Console.WriteLine($"[<] Device -> Software ({connId}): {bytes.Length} bytes");
                                await s.WriteAsync(bytes, 0, bytes.Length, ct).ConfigureAwait(false);
                            }
                            else if (evType == "close" && sockets.TryRemove(connId, out var c))
                            {
                                Console.WriteLine($"[x] Remote closed ({connId})");
                                streams.TryRemove(connId, out _);
                                try { c.Close(); } catch { }
                            }
                        }
                    }
                }
                else
                {
                    await Task.Delay(100, ct).ConfigureAwait(false);
                }
            }
            catch
            {
                try { await Task.Delay(200, ct).ConfigureAwait(false); } catch { break; }
            }
        }
        try { await pushTask.ConfigureAwait(false); } catch { }
    }
}
