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
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace Agent.Service;

/// <summary>
/// Embedded WireGuardNT (wireguard.dll) + pure C# X25519 + RFC 5389 STUN client.
/// Zero external applications or MSI installers required.
/// </summary>
public static class WireGuardHelper
{
    public const string AdapterName = "Endpoint RMM Tunnel";
    public const string TunnelType = "WireGuard";

    private static IntPtr _adapterHandle = IntPtr.Zero;
    private static readonly object _adapterLock = new();

    [DllImport("wireguard.dll", EntryPoint = "WireGuardCreateAdapter", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr WireGuardCreateAdapter(string name, string tunnelType, IntPtr requestedGuid);

    [DllImport("wireguard.dll", EntryPoint = "WireGuardOpenAdapter", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr WireGuardOpenAdapter(string name);

    [DllImport("wireguard.dll", EntryPoint = "WireGuardCloseAdapter")]
    private static extern void WireGuardCloseAdapter(IntPtr adapter);

    [DllImport("wireguard.dll", EntryPoint = "WireGuardSetAdapterState", SetLastError = true)]
    private static extern bool WireGuardSetAdapterState(IntPtr adapter, int state);

    [DllImport("wireguard.dll", EntryPoint = "WireGuardSetConfiguration", SetLastError = true)]
    private static extern bool WireGuardSetConfiguration(IntPtr adapter, byte[] config, uint bytes);

    [DllImport("wireguard.dll", EntryPoint = "WireGuardGetConfiguration", SetLastError = true)]
    private static extern bool WireGuardGetConfiguration(IntPtr adapter, byte[] config, ref uint bytes);

    public static (ulong TxBytes, ulong RxBytes, ulong LastHandshake) GetPeerStats()
    {
        lock (_adapterLock)
        {
            if (_adapterHandle == IntPtr.Zero) return (0, 0, 0);
            try
            {
                uint size = 4096;
                byte[] buf = new byte[size];
                if (WireGuardGetConfiguration(_adapterHandle, buf, ref size) && size >= 80 + 136)
                {
                    uint peersCount = BitConverter.ToUInt32(buf, 72);
                    if (peersCount >= 1)
                    {
                        ulong tx = BitConverter.ToUInt64(buf, 80 + 104);
                        ulong rx = BitConverter.ToUInt64(buf, 80 + 112);
                        ulong hs = BitConverter.ToUInt64(buf, 80 + 120);
                        return (tx, rx, hs);
                    }
                }
            }
            catch { }
            return (0, 0, 0);
        }
    }

    public static void EnsureFirewallRules(ushort udpPort)
    {
        try
        {
            RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"EndpointRMM_WG_{udpPort}\"", null);
            RunProcess("netsh.exe", $"advfirewall firewall add rule name=\"EndpointRMM_WG_{udpPort}\" dir=in action=allow protocol=UDP localport={udpPort}", null);
            RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"EndpointRMM_ICMP\"", null);
            RunProcess("netsh.exe", $"advfirewall firewall add rule name=\"EndpointRMM_ICMP\" dir=in action=allow protocol=icmpv4:8,any", null);
            RunProcess("netsh.exe", $"advfirewall firewall delete rule name=\"EndpointRMM_WG_TCP_In\"", null);
            RunProcess("netsh.exe", $"advfirewall firewall add rule name=\"EndpointRMM_WG_TCP_In\" dir=in action=allow protocol=TCP localip=10.200.0.1", null);
        }
        catch { }
    }

    public static string ChooseBestEndpoint(List<string> myEndpoints, List<string> peerEndpoints)
    {
        if (peerEndpoints == null || peerEndpoints.Count == 0) return null;

        // 1. If both laptops have a global IPv6 endpoint ([2401:...]:port), prefer IPv6 to bypass IPv4 CGNAT!
        bool myHasV6 = myEndpoints?.Any(e => e.StartsWith("[")) == true;
        string peerV6 = peerEndpoints.FirstOrDefault(e => e.StartsWith("["));
        if (myHasV6 && !string.IsNullOrEmpty(peerV6))
        {
            return peerV6;
        }

        // 2. If both laptops share the same IPv4 public IP (same router/Wi-Fi), prefer LAN IPv4 to avoid Hairpin NAT block
        string myPubV4 = myEndpoints?.FirstOrDefault(e => !e.StartsWith("["))?.Split(':')[0];
        string peerPubV4 = peerEndpoints.FirstOrDefault(e => !e.StartsWith("["))?.Split(':')[0];
        if (!string.IsNullOrEmpty(myPubV4) && myPubV4 == peerPubV4)
        {
            string lanV4 = peerEndpoints.FirstOrDefault(e => !e.StartsWith("[") && !e.StartsWith(peerPubV4 + ":"));
            if (!string.IsNullOrEmpty(lanV4)) return lanV4;
        }

        return peerEndpoints[0];
    }

    public static void EnsureDllPresent()
    {
        string dllPath = Path.Combine(AppContext.BaseDirectory, "wireguard.dll");
        if (!File.Exists(dllPath))
        {
            throw new FileNotFoundException("Embedded wireguard.dll was not found next to Agent.Service.exe.");
        }
    }

    public static (string PrivateKeyBase64, string PublicKeyBase64) GenerateKeyPair()
    {
        var priv = new byte[32];
        using (var rng = RandomNumberGenerator.Create())
        {
            rng.GetBytes(priv);
        }
        // RFC 7748 clamping
        priv[0] &= 248;
        priv[31] &= 127;
        priv[31] |= 64;

        var pub = X25519BasePointMultiply(priv);
        return (Convert.ToBase64String(priv), Convert.ToBase64String(pub));
    }

    /// <summary>
    /// RFC 7748 Curve25519 scalar multiplication with base point u = 9.
    /// </summary>
    private static byte[] X25519BasePointMultiply(byte[] kBytes)
    {
        BigInteger p = (BigInteger.One << 255) - 19;
        BigInteger a24 = new BigInteger(121665);

        byte[] clamped = (byte[])kBytes.Clone();
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;

        // Little-endian unsigned BigInteger
        byte[] le = new byte[33];
        Buffer.BlockCopy(clamped, 0, le, 0, 32);
        BigInteger k = new BigInteger(le);

        BigInteger x1 = new BigInteger(9);
        BigInteger x2 = BigInteger.One;
        BigInteger z2 = BigInteger.Zero;
        BigInteger x3 = x1;
        BigInteger z3 = BigInteger.One;
        int swap = 0;

        for (int t = 254; t >= 0; t--)
        {
            int kt = ((k >> t) & BigInteger.One) == BigInteger.One ? 1 : 0;
            swap ^= kt;
            if (swap != 0)
            {
                (x2, x3) = (x3, x2);
                (z2, z3) = (z3, z2);
            }
            swap = kt;

            BigInteger A = (x2 + z2) % p;
            BigInteger AA = (A * A) % p;
            BigInteger B = (x2 - z2 + p) % p;
            BigInteger BB = (B * B) % p;
            BigInteger E = (AA - BB + p) % p;
            BigInteger C = (x3 + z3) % p;
            BigInteger D = (x3 - z3 + p) % p;
            BigInteger DA = (D * A) % p;
            BigInteger CB = (C * B) % p;

            BigInteger sum = (DA + CB) % p;
            x3 = (sum * sum) % p;
            BigInteger diff = (DA - CB + p) % p;
            z3 = (x1 * ((diff * diff) % p)) % p;
            x2 = (AA * BB) % p;
            z2 = (E * ((AA + (a24 * E) % p) % p)) % p;
        }

        if (swap != 0)
        {
            (x2, x3) = (x3, x2);
            (z2, z3) = (z3, z2);
        }

        BigInteger z2Inv = BigInteger.ModPow(z2, p - 2, p);
        BigInteger res = (x2 * z2Inv) % p;

        byte[] resBytes = res.ToByteArray();
        byte[] outBytes = new byte[32];
        Buffer.BlockCopy(resBytes, 0, outBytes, 0, Math.Min(32, resBytes.Length));
        return outBytes;
    }

    public static void StartTunnel(
        string privateKeyB64,
        ushort listenPort,
        string localIp,
        string peerPublicKeyB64 = null,
        string peerEndpoint = null,
        string[] allowedCidrs = null)
    {
        EnsureDllPresent();
        lock (_adapterLock)
        {
            StopTunnelInternal();

            IntPtr handle = WireGuardCreateAdapter(AdapterName, TunnelType, IntPtr.Zero);
            if (handle == IntPtr.Zero)
            {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException($"WireGuardCreateAdapter failed (Win32 error {err}). Ensure Agent runs as Administrator.");
            }
            _adapterHandle = handle;

            byte[] cfg = BuildWireGuardConfig(privateKeyB64, listenPort, peerPublicKeyB64, peerEndpoint, allowedCidrs);
            if (!WireGuardSetConfiguration(_adapterHandle, cfg, (uint)cfg.Length))
            {
                int err = Marshal.GetLastWin32Error();
                StopTunnelInternal();
                throw new InvalidOperationException($"WireGuardSetConfiguration failed (Win32 error {err}).");
            }

            if (!WireGuardSetAdapterState(_adapterHandle, 1 /* UP */))
            {
                int err = Marshal.GetLastWin32Error();
                StopTunnelInternal();
                throw new InvalidOperationException($"WireGuardSetAdapterState(UP) failed (Win32 error {err}).");
            }

            ConfigureAdapterIpAndRoutes(localIp, allowedCidrs);
        }
    }

    public static void UpdatePeer(
        string privateKeyB64,
        ushort listenPort,
        string peerPublicKeyB64,
        string peerEndpoint,
        string[] allowedCidrs)
    {
        lock (_adapterLock)
        {
            if (_adapterHandle == IntPtr.Zero) return;
            byte[] cfg = BuildWireGuardConfig(privateKeyB64, listenPort, peerPublicKeyB64, peerEndpoint, allowedCidrs);
            WireGuardSetConfiguration(_adapterHandle, cfg, (uint)cfg.Length);
        }
    }

    public static void StopTunnel()
    {
        lock (_adapterLock)
        {
            StopTunnelInternal();
        }
    }

    private static void StopTunnelInternal()
    {
        if (_adapterHandle != IntPtr.Zero)
        {
            try { WireGuardSetAdapterState(_adapterHandle, 0 /* DOWN */); } catch { }
            try { WireGuardCloseAdapter(_adapterHandle); } catch { }
            _adapterHandle = IntPtr.Zero;
        }
        else
        {
            try
            {
                IntPtr existing = WireGuardOpenAdapter(AdapterName);
                if (existing != IntPtr.Zero)
                {
                    WireGuardCloseAdapter(existing);
                }
            }
            catch { }
        }
    }

    private static void ConfigureAdapterIpAndRoutes(string localIp, string[] allowedCidrs)
    {
        RunProcess("netsh.exe", $"interface ip set address name=\"{AdapterName}\" static {localIp} 255.255.255.0", null);
        Thread.Sleep(500);
        if (allowedCidrs != null)
        {
            foreach (var cidr in allowedCidrs)
            {
                if (string.IsNullOrWhiteSpace(cidr) || cidr.StartsWith("10.200.0.")) continue;
                var parts = cidr.Split('/');
                if (parts.Length == 2 && int.TryParse(parts[1], out int prefixLen))
                {
                    string mask = PrefixToNetmask(prefixLen);
                    RunProcess("route.exe", $"delete {parts[0]}", null);
                    RunProcess("route.exe", $"add {parts[0]} mask {mask} 10.200.0.1 metric 5", null);
                }
            }
        }
    }

    private static string PrefixToNetmask(int prefix)
    {
        uint mask = prefix == 0 ? 0 : 0xFFFFFFFF << (32 - prefix);
        return $"{(mask >> 24) & 0xFF}.{(mask >> 16) & 0xFF}.{(mask >> 8) & 0xFF}.{mask & 0xFF}";
    }

    private static byte[] BuildWireGuardConfig(
        string privateKeyB64,
        ushort listenPort,
        string peerPublicKeyB64,
        string peerEndpoint,
        string[] allowedCidrs)
    {
        bool hasPeer = !string.IsNullOrWhiteSpace(peerPublicKeyB64);
        int allowedCount = (hasPeer && allowedCidrs != null) ? allowedCidrs.Length : 0;

        int totalSize = 80 + (hasPeer ? (136 + allowedCount * 24) : 0);
        byte[] buf = new byte[totalSize];

        // WIREGUARD_INTERFACE (80 bytes)
        // Flags: HAS_PRIVATE_KEY (2) | HAS_LISTEN_PORT (4) | REPLACE_PEERS (8) = 14
        BitConverter.GetBytes((uint)14).CopyTo(buf, 0);
        BitConverter.GetBytes(listenPort).CopyTo(buf, 4);
        byte[] privBytes = Convert.FromBase64String(privateKeyB64);
        Buffer.BlockCopy(privBytes, 0, buf, 6, Math.Min(32, privBytes.Length));
        BitConverter.GetBytes((uint)(hasPeer ? 1 : 0)).CopyTo(buf, 72);

        if (hasPeer)
        {
            int pOff = 80;
            // Flags: HAS_PUBLIC_KEY (1) | HAS_PERSISTENT_KEEPALIVE (4) | REPLACE_ALLOWED_IPS (32) = 37
            uint peerFlags = 1 | 4 | 32;
            if (!string.IsNullOrWhiteSpace(peerEndpoint) && TryParseEndpoint(peerEndpoint, out var epIp, out ushort epPort))
            {
                peerFlags |= 8; // HAS_ENDPOINT
                if (epIp.AddressFamily == AddressFamily.InterNetwork)
                {
                    BitConverter.GetBytes((ushort)2).CopyTo(buf, pOff + 76); // AF_INET
                    buf[pOff + 78] = (byte)(epPort >> 8);
                    buf[pOff + 79] = (byte)(epPort & 0xFF);
                    Buffer.BlockCopy(epIp.GetAddressBytes(), 0, buf, pOff + 80, 4);
                }
                else if (epIp.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    BitConverter.GetBytes((ushort)23).CopyTo(buf, pOff + 76); // AF_INET6 on Windows
                    buf[pOff + 78] = (byte)(epPort >> 8);
                    buf[pOff + 79] = (byte)(epPort & 0xFF);
                    // +80..83: sin6_flowinfo = 0
                    Buffer.BlockCopy(epIp.GetAddressBytes(), 0, buf, pOff + 84, 16);
                    // +100..103: sin6_scope_id = 0
                }
            }

            BitConverter.GetBytes(peerFlags).CopyTo(buf, pOff);
            byte[] pubBytes = Convert.FromBase64String(peerPublicKeyB64);
            Buffer.BlockCopy(pubBytes, 0, buf, pOff + 8, Math.Min(32, pubBytes.Length));
            BitConverter.GetBytes((ushort)15).CopyTo(buf, pOff + 72); // PersistentKeepalive = 15s
            BitConverter.GetBytes((uint)allowedCount).CopyTo(buf, pOff + 128);

            for (int i = 0; i < allowedCount; i++)
            {
                int aOff = pOff + 136 + i * 24;
                var parts = allowedCidrs[i].Split('/');
                if (parts.Length == 2 && IPAddress.TryParse(parts[0], out var ip) && byte.TryParse(parts[1], out byte cidr))
                {
                    Buffer.BlockCopy(ip.GetAddressBytes(), 0, buf, aOff, 4);
                    BitConverter.GetBytes((ushort)2).CopyTo(buf, aOff + 16); // AF_INET
                    buf[aOff + 18] = cidr;
                }
            }
        }

        return buf;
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

    private static bool TryParseEndpoint(string endpoint, out IPAddress ip, out ushort port)
    {
        ip = null;
        port = 0;
        if (string.IsNullOrWhiteSpace(endpoint)) return false;

        if (endpoint.StartsWith("["))
        {
            int closeIdx = endpoint.IndexOf("]:");
            if (closeIdx > 1)
            {
                string ipStr = endpoint.Substring(1, closeIdx - 1);
                string portStr = endpoint.Substring(closeIdx + 2);
                return IPAddress.TryParse(ipStr, out ip) && ushort.TryParse(portStr, out port);
            }
            return false;
        }

        int lastColon = endpoint.LastIndexOf(':');
        if (lastColon > 0)
        {
            string ipStr = endpoint.Substring(0, lastColon);
            string portStr = endpoint.Substring(lastColon + 1);
            return IPAddress.TryParse(ipStr, out ip) && ushort.TryParse(portStr, out port);
        }
        return false;
    }

    public static async Task<List<string>> DiscoverEndpointsAsync(int localUdpPort)
    {
        var endpoints = new List<string>();

        // 1. Try IPv6 global unicast (bypasses IPv4 CGNAT on 4G/5G hotspots!)
        string stunV6 = await ProbeStunV6Async(localUdpPort, "stun.l.google.com", 19302).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(stunV6))
        {
            endpoints.Add(stunV6);
        }
        foreach (var v6 in GetGlobalIpv6Addresses())
        {
            string ep6 = $"[{v6}]:{localUdpPort}";
            if (!endpoints.Contains(ep6)) endpoints.Add(ep6);
        }

        // 2. Try IPv4 STUN + LAN IPv4 (gateway-facing NICs first)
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

    private static async Task<string> ProbeStunV6Async(int localUdpPort, string stunHost, int stunPort)
    {
        try
        {
            var addrs = await Dns.GetHostAddressesAsync(stunHost).ConfigureAwait(false);
            var ipv6 = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetworkV6);
            if (ipv6 == null) return null;

            using var udp = new UdpClient(localUdpPort, AddressFamily.InterNetworkV6);
            udp.Client.ReceiveTimeout = 2000;

            var txId = new byte[12];
            using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(txId); }

            var req = new byte[20];
            req[0] = 0x00; req[1] = 0x01;
            req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42;
            Buffer.BlockCopy(txId, 0, req, 8, 12);

            await udp.SendAsync(req, req.Length, new IPEndPoint(ipv6, stunPort)).ConfigureAwait(false);

            var recvTask = udp.ReceiveAsync();
            if (await Task.WhenAny(recvTask, Task.Delay(2000)).ConfigureAwait(false) != recvTask) return null;

            byte[] resp = recvTask.Result.Buffer;
            if (resp.Length < 20) return null;

            int pos = 20;
            while (pos + 4 <= resp.Length)
            {
                int attrType = (resp[pos] << 8) | resp[pos + 1];
                int attrLen = (resp[pos + 2] << 8) | resp[pos + 3];
                pos += 4;
                if (pos + attrLen > resp.Length) break;

                if ((attrType == 0x0020 || attrType == 0x0001) && attrLen >= 20 && resp[pos + 1] == 0x02)
                {
                    int port = (resp[pos + 2] << 8) | resp[pos + 3];
                    var ipBytes = new byte[16];
                    Buffer.BlockCopy(resp, pos + 4, ipBytes, 0, 16);

                    if (attrType == 0x0020)
                    {
                        port ^= 0x2112;
                        for (int i = 0; i < 4; i++) ipBytes[i] ^= req[4 + i];
                        for (int i = 4; i < 16; i++) ipBytes[i] ^= txId[i - 4];
                    }

                    return $"[{new IPAddress(ipBytes)}]:{port}";
                }
                pos += (attrLen + 3) & ~3;
            }
        }
        catch { }
        return null;
    }

    private static List<string> GetGlobalIpv6Addresses()
    {
        var ips = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.Name.IndexOf(AdapterName, StringComparison.OrdinalIgnoreCase) >= 0) continue;
                foreach (var addr in ni.GetIPProperties().UnicastAddresses)
                {
                    if (addr.Address.AddressFamily == AddressFamily.InterNetworkV6
                        && !addr.Address.IsIPv6LinkLocal
                        && !addr.Address.IsIPv6SiteLocal
                        && !IPAddress.IsLoopback(addr.Address))
                    {
                        byte firstByte = addr.Address.GetAddressBytes()[0];
                        // Global unicast IPv6 starts with 2000::/3 (0x20..0x3f)
                        if ((firstByte & 0xE0) == 0x20)
                        {
                            ips.Add(addr.Address.ToString());
                        }
                    }
                }
            }
        }
        catch { }
        return ips;
    }

    private static async Task<string> ProbeStunAsync(int localUdpPort, string stunHost, int stunPort)
    {
        try
        {
            using var udp = new UdpClient(localUdpPort);
            udp.Client.ReceiveTimeout = 2000;

            var txId = new byte[12];
            using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(txId); }

            var req = new byte[20];
            req[0] = 0x00; req[1] = 0x01;
            req[2] = 0x00; req[3] = 0x00;
            req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42;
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

                pos += (attrLen + 3) & ~3;
            }
        }
        catch { }
        return null;
    }

    private static List<string> GetLocalIpv4Addresses()
    {
        var gatewayIps = new List<string>();
        var isolatedIps = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.Name.IndexOf(AdapterName, StringComparison.OrdinalIgnoreCase) >= 0) continue;
                var props = ni.GetIPProperties();
                bool hasGateway = props.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any));
                foreach (var addr in props.UnicastAddresses)
                {
                    if (addr.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        string ipStr = addr.Address.ToString();
                        if (!ipStr.StartsWith("127.") && !ipStr.StartsWith("169.254.") && !ipStr.StartsWith("10.200.0."))
                        {
                            if (hasGateway) gatewayIps.Add(ipStr);
                            else isolatedIps.Add(ipStr);
                        }
                    }
                }
            }
        }
        catch { }
        gatewayIps.AddRange(isolatedIps);
        return gatewayIps;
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
/// Runs on Laptop B (Target) inside RemoteExecutionService using embedded wireguard.dll.
/// </summary>
public sealed class WireGuardP2PServer
{
    public const ushort ListenPort = 51820;

    private readonly HttpClient _http;
    private readonly Uri _baseUri;
    private readonly ILogger _log;

    private string _activeLinkId;
    private string _bPrivateKey;
    private string _bPublicKey;
    private List<string> _bEndpoints;
    private string _configuredAPubKey;
    private bool _isSettingUp;
    private CancellationTokenSource _proxyCts;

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
                _log.LogInformation("Stopping embedded WireGuard P2P link {Id}", _activeLinkId);
                _activeLinkId = null;
                _configuredAPubKey = null;
                try { _proxyCts?.Cancel(); } catch { }
                WireGuardHelper.StopTunnel();
                WireGuardHelper.ConfigureWindowsNat(false, _log);
            }
            return;
        }

        var item = linksElem[0];
        string linkId = item.GetProperty("link_id").GetString();
        string targetSubnet = item.TryGetProperty("target_subnet", out var ts) ? ts.GetString() : "";
        int? targetPort = (item.TryGetProperty("target_port", out var tp) && tp.ValueKind == JsonValueKind.Number) ? tp.GetInt32() : (int?)null;
        string status = item.TryGetProperty("status", out var st) ? st.GetString() : "pending";
        string aPubKey = item.TryGetProperty("a_public_key", out var apk) && apk.ValueKind == JsonValueKind.String ? apk.GetString() : null;
        var aEndpointsList = new List<string>();
        if (item.TryGetProperty("a_endpoints", out var aeps) && aeps.ValueKind == JsonValueKind.Array)
        {
            foreach (var ae in aeps.EnumerateArray())
            {
                var s = ae.GetString();
                if (!string.IsNullOrEmpty(s)) aEndpointsList.Add(s);
            }
        }
        string aEndpoint = WireGuardHelper.ChooseBestEndpoint(_bEndpoints, aEndpointsList);

        if (status == "closed") return;

        if (_activeLinkId != linkId && !_isSettingUp)
        {
            _isSettingUp = true;
            _ = Task.Run(async () =>
            {
                try
                {
                    await SetupBAsync(deviceId, secret, linkId, targetSubnet, targetPort, ct).ConfigureAwait(false);
                    _activeLinkId = linkId;
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "Embedded WireGuard P2P setup failed for {Id}: {Msg}", linkId, ex.Message);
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
                _log.LogInformation("Adding Laptop A peer {Key} to embedded WireGuard adapter (endpoints: {Eps})", aPubKey, string.Join(", ", aEndpointsList));
                WireGuardHelper.UpdatePeer(_bPrivateKey, ListenPort, aPubKey, aEndpoint, new[] { "10.200.0.2/32" });
                _configuredAPubKey = aPubKey;

                if (aEndpointsList.Count > 1)
                {
                    _ = Task.Run(async () =>
                    {
                        int idx = Math.Max(0, aEndpointsList.IndexOf(aEndpoint));
                        while (_activeLinkId == linkId && _configuredAPubKey == aPubKey && !ct.IsCancellationRequested)
                        {
                            await Task.Delay(3000, ct).ConfigureAwait(false);
                            var (_, _, hs) = WireGuardHelper.GetPeerStats();
                            if (hs > 0) break;
                            idx = (idx + 1) % aEndpointsList.Count;
                            WireGuardHelper.UpdatePeer(_bPrivateKey, ListenPort, aPubKey, aEndpointsList[idx], new[] { "10.200.0.2/32" });
                        }
                    }, ct);
                }
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Failed to add WireGuard peer: {Msg}", ex.Message);
            }
        }
    }

    private async Task SetupBAsync(string deviceId, string secret, string linkId, string targetSubnet, int? targetPort, CancellationToken ct)
    {
        WireGuardHelper.EnsureFirewallRules(ListenPort);
        (_bPrivateKey, _bPublicKey) = WireGuardHelper.GenerateKeyPair();
        _bEndpoints = await WireGuardHelper.DiscoverEndpointsAsync(ListenPort).ConfigureAwait(false);
        var endpoints = _bEndpoints;

        WireGuardHelper.StartTunnel(_bPrivateKey, ListenPort, "10.200.0.1");
        WireGuardHelper.ConfigureWindowsNat(true, _log);

        // Start local TCP P2P forwarder on 10.200.0.1 -> targetIp (works on Windows Home where New-NetNat is unavailable)
        try { _proxyCts?.Cancel(); } catch { }
        _proxyCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        string targetIp = (targetSubnet ?? "").Split('/')[0];
        if (IPAddress.TryParse(targetIp, out _))
        {
            int[] ports = targetPort.HasValue
                ? new[] { targetPort.Value }
                : new[] { 18501, 502, 4370, 80, 443, 20547, 22, 3389, 8080, 9100 };
            foreach (int p in ports)
            {
                _ = Task.Run(() => RunP2pTcpForwarderAsync(IPAddress.Parse("10.200.0.1"), p, targetIp, p, _proxyCts.Token), _proxyCts.Token);
            }
        }

        await ReportHandshakeAsync(deviceId, secret, linkId, _bPublicKey, endpoints, null, ct).ConfigureAwait(false);
        _log.LogInformation("Embedded WireGuard P2P Server ready for {Id} ({Endpoints})", linkId, string.Join(", ", endpoints));
    }

    internal static async Task RunP2pTcpForwarderAsync(IPAddress listenIp, int listenPort, string destIp, int destPort, CancellationToken ct)
    {
        TcpListener listener = null;
        for (int attempt = 0; attempt < 10 && !ct.IsCancellationRequested; attempt++)
        {
            try
            {
                listener = new TcpListener(listenIp, listenPort);
                listener.Start();
                if (destIp == "10.200.0.1") Console.WriteLine($"[OK] P2P Listener active on {listenIp}:{listenPort} -> {destIp}:{destPort}");
                break;
            }
            catch (Exception ex)
            {
                try { listener?.Stop(); } catch { }
                listener = null;
                if (attempt == 9 && destIp == "10.200.0.1")
                {
                    Console.WriteLine($"[!] Failed to bind {listenIp}:{listenPort}: {ex.Message}");
                }
                await Task.Delay(500, ct).ConfigureAwait(false);
            }
        }

        if (listener == null) return;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                var client = await listener.AcceptTcpClientAsync().ConfigureAwait(false);
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        try
                        {
                            client.NoDelay = true;
                            using var remote = new TcpClient { NoDelay = true };
                            await remote.ConnectAsync(destIp, destPort).ConfigureAwait(false);
                            bool isClientSide = (destIp == "10.200.0.1");
                            if (isClientSide) Console.WriteLine($"[+] Software <-> Laptop B <-> Device connected (Port {listenPort})");
                            var s1 = client.GetStream();
                            var s2 = remote.GetStream();
                            long txBytes = 0, rxBytes = 0;

                            var t1 = Task.Run(async () =>
                            {
                                var b = new byte[16384];
                                while (!ct.IsCancellationRequested)
                                {
                                    int n = await s1.ReadAsync(b, 0, b.Length, ct).ConfigureAwait(false);
                                    if (n <= 0) break;
                                    await s2.WriteAsync(b, 0, n, ct).ConfigureAwait(false);
                                    txBytes += n;
                                    if (isClientSide) Console.WriteLine($"[>] Software -> Device ({listenPort}): {n} bytes");
                                }
                            }, ct);

                            var t2 = Task.Run(async () =>
                            {
                                var b = new byte[16384];
                                while (!ct.IsCancellationRequested)
                                {
                                    int n = await s2.ReadAsync(b, 0, b.Length, ct).ConfigureAwait(false);
                                    if (n <= 0) break;
                                    await s1.WriteAsync(b, 0, n, ct).ConfigureAwait(false);
                                    rxBytes += n;
                                    if (isClientSide) Console.WriteLine($"[<] Device -> Software ({listenPort}): {n} bytes");
                                }
                            }, ct);

                            await Task.WhenAny(t1, t2).ConfigureAwait(false);
                            if (isClientSide) Console.WriteLine($"[-] Session closed (Port {listenPort} | Sent: {txBytes} B, Received: {rxBytes} B)");
                        }
                        catch (Exception ex)
                        {
                            if (destIp == "10.200.0.1") Console.WriteLine($"[!] P2P TCP forward error ({listenPort} -> {destIp}:{destPort}): {ex.Message}");
                        }
                    }
                }, ct);
            }
        }
        catch { }
        finally
        {
            try { listener?.Stop(); } catch { }
        }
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
/// Uses embedded wireguard.dll with zero external dependencies.
/// </summary>
public static class WireGuardP2PClient
{
    public const ushort ListenPort = 51821;

    public static async Task<int> RunAsync(Uri baseUri, string linkId, string clientSecret, CancellationToken ct)
    {
        try
        {
            WireGuardHelper.EnsureDllPresent();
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
        int? targetPort = null;
        var bEndpoints = new List<string>();

        Console.WriteLine($"[*] Exchanging 1 KB handshake with {baseUri}...");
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
            targetPort = (root.TryGetProperty("targetPort", out var tp) && tp.ValueKind == JsonValueKind.Number) ? tp.GetInt32() : (int?)null;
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
            if (attempt == 0) Console.WriteLine("[*] Waiting for Laptop B to publish its handle...");
            await Task.Delay(1500, ct).ConfigureAwait(false);
        }

        if (string.IsNullOrEmpty(bPub) || bEndpoints.Count == 0)
        {
            Console.Error.WriteLine("[ERROR] Timed out waiting for Laptop B's handle.");
            return 1;
        }

        string chosenEndpoint = WireGuardHelper.ChooseBestEndpoint(aEndpoints, bEndpoints);
        string cleanIp = (targetSubnet ?? "").Split('/')[0];

        try
        {
            WireGuardHelper.EnsureFirewallRules(ListenPort);
            WireGuardHelper.StartTunnel(
                aPriv,
                ListenPort,
                "10.200.0.2",
                bPub,
                chosenEndpoint,
                new[] { "10.200.0.1/32", targetSubnet }
            );
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ERROR] {ex.Message}");
            return 1;
        }

        Console.WriteLine("====================================================================");
        Console.WriteLine("  [OK] Direct P2P Tunnel Active! (0 Server Load, Zero External Apps)");
        Console.WriteLine($"  Peer Endpoint:  {chosenEndpoint} (All handles: {string.Join(", ", bEndpoints)})");
        Console.WriteLine($"  Routed Target:  {targetSubnet} (All TCP/UDP Ports & Ping)");
        Console.WriteLine($"  Test now:       ping {cleanIp}");
        Console.WriteLine($"  Or point your software directly to: {cleanIp}");
        Console.WriteLine("  Press Ctrl+C to disconnect and remove the virtual adapter.");
        Console.WriteLine("====================================================================");

        try
        {
            bool handshakeLogged = false;
            int epIndex = Math.Max(0, bEndpoints.IndexOf(chosenEndpoint));
            int ticksNoHandshake = 0;

            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(1000, ct).ConfigureAwait(false);
                var (tx, rx, hs) = WireGuardHelper.GetPeerStats();
                if (hs > 0 && !handshakeLogged)
                {
                    handshakeLogged = true;
                    Console.WriteLine($"[OK] WireGuard Handshake Confirmed! (Tx: {tx} B, Rx: {rx} B) -> P2P Tunnel Ready!");
                    // Check if direct IP routing (New-NetNat) replies; if not (Windows Home), start local P2P TCP proxy on cleanIp -> 10.200.0.1
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using var p = new System.Net.NetworkInformation.Ping();
                            var reply = await p.SendPingAsync(cleanIp, 1200).ConfigureAwait(false);
                            if (reply.Status == IPStatus.Success)
                            {
                                Console.WriteLine($"[OK] Direct Layer-3 ping to {cleanIp} succeeded ({reply.RoundtripTime}ms)!");
                                return;
                            }
                        }
                        catch { }

                        if (IPAddress.TryParse(cleanIp, out var bindIp))
                        {
                            Console.WriteLine($"[*] Laptop B is Windows Home (no WinNat); binding {cleanIp} over 8ms WireGuard P2P...");
                            var psi = new ProcessStartInfo
                            {
                                FileName = "netsh.exe",
                                Arguments = $"interface ip add address name=\"{WireGuardHelper.AdapterName}\" {cleanIp} 255.255.255.255",
                                UseShellExecute = false,
                                CreateNoWindow = true
                            };
                            try { using var pr = Process.Start(psi); pr?.WaitForExit(5000); } catch { }

                            int[] ports = targetPort.HasValue
                                ? new[] { targetPort.Value }
                                : new[] { 18501, 502, 4370, 80, 443, 20547, 22, 3389, 8080, 9100 };
                            foreach (int port in ports)
                            {
                                _ = Task.Run(() => WireGuardP2PServer.RunP2pTcpForwarderAsync(bindIp, port, "10.200.0.1", port, ct), ct);
                            }
                            Console.WriteLine($"[OK] {cleanIp} ready over direct WireGuard P2P (Ports: {string.Join(", ", ports)})!");
                        }
                    }, ct);
                }
                else if (hs == 0 && bEndpoints.Count > 1)
                {
                    ticksNoHandshake++;
                    if (ticksNoHandshake >= 5)
                    {
                        ticksNoHandshake = 0;
                        epIndex = (epIndex + 1) % bEndpoints.Count;
                        string nextEp = bEndpoints[epIndex];
                        Console.WriteLine($"[*] No handshake yet on {chosenEndpoint} (Tx: {tx} B, Rx: {rx} B), trying alternate: {nextEp}");
                        chosenEndpoint = nextEp;
                        WireGuardHelper.UpdatePeer(aPriv, ListenPort, bPub, nextEp, new[] { "10.200.0.1/32", targetSubnet });
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            Console.WriteLine("\n[*] Disconnecting P2P tunnel...");
            WireGuardHelper.StopTunnel();
        }

        return 0;
    }
}
