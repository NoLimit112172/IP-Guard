using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using IPGuard.Engine;
using IPGuard.Core.IO;
using IPGuard.Service.Configuration;
using IPGuard.Service.Ports;
using IPGuard.Service.Probes;
using Microsoft.Win32;

namespace IPGuard.ServiceHost.Adapters;

/// <summary>
/// Production Windows route/proxy resolver delegating all decisions to shared pure ProxyPolicyEvaluator.
/// Explicitly reads HKEY_USERS\<TargetUserSid> (never SYSTEM HKCU) and NEVER silently degrades TargetUserProxy to direct!
/// </summary>
public sealed class WindowsProxyPolicyResolver : IProxyPolicyResolver
{
    public ResolvedRoute Resolve(GuardServiceConfig config)
    {
        if (config.RoutePolicy != NetworkRoutePolicy.TargetUserProxy)
            return ProxyPolicyEvaluator.Evaluate(config, targetUserSnapshot: null);

        var snap = ReadTargetUserRegistrySnapshot(config.TargetUserSid);
        return ProxyPolicyEvaluator.Evaluate(config, snap);
    }

    private static TargetUserProxyRegistrySnapshot ReadTargetUserRegistrySnapshot(string targetUserSid)
    {
        if (string.IsNullOrWhiteSpace(targetUserSid))
            return new TargetUserProxyRegistrySnapshot(false, false, false, null, null);

        try
        {
            using var key = Registry.Users.OpenSubKey($@"{targetUserSid}\Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: false);
            if (key is null)
                return new TargetUserProxyRegistrySnapshot(false, true, false, null, null);

            bool enabled = key.GetValue("ProxyEnable") is int i && i == 1;
            var server = key.GetValue("ProxyServer") as string;
            var autoCfg = key.GetValue("AutoConfigURL") as string;
            return new TargetUserProxyRegistrySnapshot(true, true, enabled, server, autoCfg);
        }
        catch
        {
            return new TargetUserProxyRegistrySnapshot(true, false, false, null, null);
        }
    }
}

/// <summary>
/// Production HTTPS probe transport using SocketsHttpHandler:
/// - Ignores inherited HTTP_PROXY/HTTPS_PROXY/NO_PROXY env vars; uses ONLY the fixed route.
/// - Enforces TLS 1.2/1.3, HTTPS-only redirects, 1 MiB response cap, and exact curl-compatible error mapping.
/// - Supports safe DoH pinning and Claude platform.claude.com CONNECT recovery keeping claude.ai SNI & TLS cert validation.
/// </summary>
public sealed class WindowsHttpProbeTransport : IHttpProbeTransport
{
    private const int MaxResponseBytes = 1024 * 1024;

    public async Task<HttpProbeResponse> SendAsync(HttpProbeRequest request, CancellationToken ct)
    {
        if (request.RouteKind is not ("proxy" or "system") ||
            !Uri.TryCreate(request.Url, UriKind.Absolute, out var destination) ||
            destination.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(destination.UserInfo))
            return new HttpProbeResponse(false, string.Empty, ProbeTransportError.InvalidRequest, null, 0);

        if ((request.RouteKind == "proxy" &&
             !GuardServiceConfig.IsValidProxyUri(request.ProxyUri ?? "", requireLoopback: false, out _)) ||
            (request.RouteKind == "system" && !string.IsNullOrEmpty(request.ProxyUri)) ||
            (request.ClaudePlatformRecovery &&
             (request.RouteKind != "proxy" || request.Url != "https://claude.ai/cdn-cgi/trace" ||
              request.FollowRedirects || !Uri.TryCreate(request.ProxyUri, UriKind.Absolute, out var proxy) ||
              !proxy.IsLoopback || proxy.Scheme != Uri.UriSchemeHttp)))
            return new HttpProbeResponse(false, string.Empty, ProbeTransportError.InvalidRequest, null, 0);

        var sw = Stopwatch.StartNew();
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(TimeSpan.FromSeconds(Math.Clamp(request.TimeoutSec, 1, 30)));

        try
        {
            using var handler = BuildHandler(request);
            using var client = new HttpClient(handler, disposeHandler: false)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };

            using var msg = new HttpRequestMessage(HttpMethod.Get, request.Url);
            if (request.Headers is not null)
            {
                foreach (var kv in request.Headers)
                    msg.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
            }

            using var resp = await client.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token);
            if (!resp.IsSuccessStatusCode)
            {
                return new HttpProbeResponse(false, string.Empty, ProbeTransportError.HttpError,
                    HttpProbeResponse.MapExitCode(ProbeTransportError.HttpError), sw.ElapsedMilliseconds);
            }

            // Ensure redirect did not downgrade away from HTTPS
            if (resp.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps)
            {
                return new HttpProbeResponse(false, string.Empty, ProbeTransportError.TlsFailure,
                    HttpProbeResponse.MapExitCode(ProbeTransportError.TlsFailure), sw.ElapsedMilliseconds);
            }

            await using var stream = await resp.Content.ReadAsStreamAsync(timeoutCts.Token);
            using var ms = new MemoryStream();
            var buf = new byte[8192];
            int total = 0;
            while (true)
            {
                int n = await stream.ReadAsync(buf, timeoutCts.Token);
                if (n <= 0) break;
                total += n;
                if (total > MaxResponseBytes)
                    return new HttpProbeResponse(false, string.Empty, ProbeTransportError.NetworkReceive, 56, sw.ElapsedMilliseconds);
                ms.Write(buf, 0, n);
            }

            var body = Encoding.UTF8.GetString(ms.ToArray());
            return new HttpProbeResponse(true, body, ProbeTransportError.None, 0, sw.ElapsedMilliseconds);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (OperationCanceledException)
        {
            return new HttpProbeResponse(false, string.Empty, ProbeTransportError.Timeout, 28, sw.ElapsedMilliseconds);
        }
        catch (AuthenticationException)
        {
            return new HttpProbeResponse(false, string.Empty, ProbeTransportError.TlsFailure, 35, sw.ElapsedMilliseconds);
        }
        catch (HttpRequestException ex)
        {
            var err = ClassifyHttpException(ex);
            return new HttpProbeResponse(false, string.Empty, err, HttpProbeResponse.MapExitCode(err), sw.ElapsedMilliseconds);
        }
        catch (SocketException ex)
        {
            var err = ex.SocketErrorCode is SocketError.HostNotFound or SocketError.TryAgain
                ? ProbeTransportError.DnsFailure
                : ProbeTransportError.ConnectFailure;
            return new HttpProbeResponse(false, string.Empty, err, HttpProbeResponse.MapExitCode(err), sw.ElapsedMilliseconds);
        }
        catch
        {
            return new HttpProbeResponse(false, string.Empty, ProbeTransportError.ConnectFailure, 7, sw.ElapsedMilliseconds);
        }
    }

    public async Task<IReadOnlyList<string>> ResolveDohIpv4Async(string host, ResolvedRoute route, int timeoutSec, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host)) return Array.Empty<string>();
        var url = $"https://cloudflare-dns.com/dns-query?name={Uri.EscapeDataString(host)}&type=A";
        var resp = await SendAsync(new HttpProbeRequest(
            Url: url,
            RouteKind: route.RouteKind,
            ProxyUri: route.ProxyUri,
            TimeoutSec: Math.Clamp(timeoutSec, 2, 10),
            FollowRedirects: false,
            Headers: new Dictionary<string, string> { ["accept"] = "application/dns-json" }), ct);

        if (!resp.Success || string.IsNullOrWhiteSpace(resp.Body))
            return Array.Empty<string>();

        try
        {
            using var doc = JsonDocument.Parse(resp.Body);
            var root = doc.RootElement;
            if (!root.TryGetProperty("Status", out var st) || st.GetInt32() != 0)
                return Array.Empty<string>();
            if (root.TryGetProperty("TC", out var tc) && tc.ValueKind == JsonValueKind.True)
                return Array.Empty<string>();

            var list = new List<string>();
            if (root.TryGetProperty("Answer", out var answers) && answers.ValueKind == JsonValueKind.Array)
            {
                foreach (var a in answers.EnumerateArray())
                {
                    if (a.TryGetProperty("type", out var t) && t.GetInt32() == 1 &&
                        a.TryGetProperty("data", out var d) && d.ValueKind == JsonValueKind.String)
                    {
                        var ip = d.GetString() ?? string.Empty;
                        if (!GuardPolicyConfig.IsPublicIpv4(ip))
                            return Array.Empty<string>();
                        list.Add(ip);
                    }
                }
            }
            return list.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToList();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    // Never use an ambient bypass list or a local-host exception on an explicitly proxied route.
    private sealed class FixedProxy(Uri address) : IWebProxy
    {
        public ICredentials? Credentials { get; set; }
        public Uri GetProxy(Uri destination) => address;
        public bool IsBypassed(Uri host) => false;
    }

    private static SocketsHttpHandler BuildHandler(HttpProbeRequest req)
    {
        var handler = new SocketsHttpHandler
        {
            UseCookies = false,
            AllowAutoRedirect = req.FollowRedirects,
            MaxAutomaticRedirections = 3,
            ConnectTimeout = TimeSpan.FromSeconds(Math.Clamp(req.TimeoutSec, 2, 9)),
            PooledConnectionLifetime = TimeSpan.Zero,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
            }
        };

        if (req.RouteKind == "proxy")
        {
            handler.UseProxy = true;
            handler.Proxy = new FixedProxy(new Uri(req.ProxyUri!));

            // Safe Claude recovery under explicit loopback HTTP proxy:
            // CONNECT to platform.claude.com:443 via the SAME loopback proxy, then wrap TLS with SNI & cert validation for claude.ai!
            if (req.ClaudePlatformRecovery && req.Url == "https://claude.ai/cdn-cgi/trace")
            {
                var proxyUri = new Uri(req.ProxyUri!);
                handler.UseProxy = false;
                handler.ConnectCallback = async (_, token) =>
                {
                    var sock = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try
                    {
                        await sock.ConnectAsync(proxyUri.DnsSafeHost, proxyUri.Port, token);
                        var ns = new NetworkStream(sock, ownsSocket: true);
                        var connectCmd = Encoding.ASCII.GetBytes("CONNECT platform.claude.com:443 HTTP/1.1\r\nHost: platform.claude.com:443\r\n\r\n");
                        await ns.WriteAsync(connectCmd, token);
                        await ReadHttpConnectOkAsync(ns, token);
                        return ns;
                    }
                    catch
                    {
                        sock.Dispose();
                        throw;
                    }
                };
            }
        }
        else
        {
            // Explicit system route: explicitly disable ambient proxy env vars!
            handler.UseProxy = false;
            if (!string.IsNullOrEmpty(req.ResolveHost) && GuardPolicyConfig.IsPublicIpv4(req.ResolveIp) &&
                string.Equals(new Uri(req.Url).Host, req.ResolveHost, StringComparison.OrdinalIgnoreCase) &&
                IPAddress.TryParse(req.ResolveIp, out var pinned))
            {
                handler.ConnectCallback = async (ctx, token) =>
                {
                    if (!string.Equals(ctx.DnsEndPoint.Host, req.ResolveHost, StringComparison.OrdinalIgnoreCase))
                        throw new HttpRequestException("Unexpected pinned host");
                    var sock = new Socket(pinned.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try
                    {
                        await sock.ConnectAsync(pinned, ctx.DnsEndPoint.Port, token);
                        return new NetworkStream(sock, ownsSocket: true);
                    }
                    catch
                    {
                        sock.Dispose();
                        throw;
                    }
                };
            }
        }

        return handler;
    }

    private static async Task ReadHttpConnectOkAsync(Stream ns, CancellationToken ct)
    {
        var headerBytes = new List<byte>(256);
        var b = new byte[1];
        while (headerBytes.Count < 4096)
        {
            int n = await ns.ReadAsync(b, ct);
            if (n <= 0) throw new IOException("Proxy closed CONNECT stream");
            headerBytes.Add(b[0]);
            int c = headerBytes.Count;
            if (c >= 4 && headerBytes[c - 4] == '\r' && headerBytes[c - 3] == '\n' && headerBytes[c - 2] == '\r' && headerBytes[c - 1] == '\n')
                break;
        }
        var statusLine = Encoding.ASCII.GetString(headerBytes.ToArray()).Split("\r\n", 2)[0];
        if (!Regex.IsMatch(statusLine, @"^HTTP/1\.[01] 200(?: |$)", RegexOptions.CultureInvariant) ||
            !Encoding.ASCII.GetString(headerBytes.ToArray()).EndsWith("\r\n\r\n", StringComparison.Ordinal))
            throw new HttpRequestException("Proxy CONNECT failed");
    }

    private static ProbeTransportError ClassifyHttpException(HttpRequestException ex)
    {
        if (ex.HttpRequestError == HttpRequestError.SecureConnectionError || ex.InnerException is AuthenticationException) return ProbeTransportError.TlsFailure;
        if (ex.HttpRequestError == HttpRequestError.NameResolutionError) return ProbeTransportError.DnsFailure;
        if (ex.HttpRequestError == HttpRequestError.ResponseEnded) return ProbeTransportError.EmptyResponse;
        if (ex.InnerException is SocketException se)
        {
            return se.SocketErrorCode is SocketError.HostNotFound or SocketError.TryAgain
                ? ProbeTransportError.DnsFailure
                : ProbeTransportError.ConnectFailure;
        }
        if (ex.InnerException is IOException) return ProbeTransportError.NetworkReceive;
        return ProbeTransportError.ConnectFailure;
    }
}

public sealed class WindowsGeoLookupClient : IGeoLookupClient
{
    private readonly IHttpProbeTransport _http;
    private readonly IClock _clock;
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (GeoLookupResult Geo, DateTimeOffset Expiry)> _cache = new(StringComparer.Ordinal);

    private bool TryRead(string ip, out GeoLookupResult value)
    {
        if (_cache.TryGetValue(ip, out var item) && item.Expiry > _clock.Now)
        {
            value = item.Geo;
            return true;
        }
        value = new GeoLookupResult(false, string.Empty, string.Empty);
        return false;
    }

    public WindowsGeoLookupClient(IHttpProbeTransport http, IClock clock)
    {
        _http = http;
        _clock = clock;
    }

    public async Task<GeoLookupResult> LookupSingleAsync(string ip, ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(ip)) return new GeoLookupResult(false, string.Empty, string.Empty);
        if (TryRead(ip, out var cached)) return cached;

        var r1 = await _http.SendAsync(new HttpProbeRequest($"https://ip.net.coffee/api/geoip/{Uri.EscapeDataString(ip)}", route.RouteKind, route.ProxyUri, 8, true), ct);
        if (r1.Success)
        {
            var cc = ExtractCountryCode(r1.Body, "country_code");
            if (!string.IsNullOrEmpty(cc))
            {
                var res = new GeoLookupResult(true, cc, "ip.net.coffee");
                _cache[ip] = (res, _clock.Now.AddMinutes(10));
                return res;
            }
        }

        var r2 = await _http.SendAsync(new HttpProbeRequest($"https://ipinfo.io/{Uri.EscapeDataString(ip)}/json", route.RouteKind, route.ProxyUri, 8, true), ct);
        if (r2.Success)
        {
            var cc = ExtractCountryCode(r2.Body, "country");
            if (!string.IsNullOrEmpty(cc))
            {
                var res = new GeoLookupResult(true, cc, "ipinfo");
                _cache[ip] = (res, _clock.Now.AddMinutes(10));
                return res;
            }
        }

        return new GeoLookupResult(false, string.Empty, string.Empty);
    }

    public async Task<IReadOnlyDictionary<string, GeoLookupResult>> LookupBatchAsync(IReadOnlyList<string> ips, ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct)
    {
        var uniq = ips.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.Ordinal).ToList();
        var todo = uniq.Where(ip => !TryRead(ip, out _)).ToList();

        if (todo.Count > 0)
        {
            var url = "https://ip.net.coffee/api/geoip-batch?ips=" + string.Join(",", todo.Select(Uri.EscapeDataString));
            var resp = await _http.SendAsync(new HttpProbeRequest(url, route.RouteKind, route.ProxyUri, 10, true), ct);

            // Single transport-error retry within round deadline (matching checks.ps1 lines 134-138)
            if (!resp.Success && resp.CurlCompatibleExitCode is 28 or 35 or 52 or 55 or 56 &&
                (deadline - _clock.Now).TotalSeconds >= 9)
            {
                await _clock.DelayAsync(TimeSpan.FromMilliseconds(400), ct);
                resp = await _http.SendAsync(new HttpProbeRequest(url, route.RouteKind, route.ProxyUri, 8, true), ct);
            }

            if (resp.Success)
            {
                try
                {
                    using var doc = JsonDocument.Parse(resp.Body);
                    if (doc.RootElement.ValueKind == JsonValueKind.Object)
                    {
                        foreach (var prop in doc.RootElement.EnumerateObject())
                        {
                            if (prop.Value.ValueKind == JsonValueKind.Object &&
                                prop.Value.TryGetProperty("country_code", out var ccProp) &&
                                ccProp.ValueKind == JsonValueKind.String)
                            {
                                var cc = (ccProp.GetString() ?? string.Empty).Trim().ToLowerInvariant();
                                if (cc.Length == 2 && cc.All(char.IsAsciiLetter) && todo.Contains(prop.Name, StringComparer.Ordinal))
                                    _cache[prop.Name] = (new GeoLookupResult(true, cc, "ip.net.coffee"), _clock.Now.AddMinutes(10));
                            }
                        }
                    }
                }
                catch { }
            }
        }

        var map = new Dictionary<string, GeoLookupResult>(StringComparer.Ordinal);
        foreach (var ip in uniq)
            if (TryRead(ip, out var g)) map[ip] = g;
        return map;
    }

    private static string ExtractCountryCode(string json, string field)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty(field, out var prop) && prop.ValueKind == JsonValueKind.String)
            {
                var cc = (prop.GetString() ?? string.Empty).Trim().ToLowerInvariant();
                if (cc.Length == 2 && cc.All(char.IsAsciiLetter)) return cc;
            }
        }
        catch { }
        return string.Empty;
    }
}

public sealed class WindowsDnsLeakProbeClient : IDnsLeakProbeClient
{
    private readonly GuardServiceConfig _config;
    private readonly IHttpProbeTransport _http;
    private readonly IGeoLookupClient _geo;
    private readonly IClock _clock;

    public WindowsDnsLeakProbeClient(GuardServiceConfig config, IHttpProbeTransport http, IGeoLookupClient geo, IClock clock)
    {
        _config = config;
        _http = http;
        _geo = geo;
        _clock = clock;
    }

    public async Task<DnsProbeOutcome> CheckAsync(ResolvedRoute route, DateTimeOffset deadline, CancellationToken ct)
    {
        var now = _clock.Now;
        if (!_config.Policy.DnsEnabled)
            return new DnsProbeOutcome(now, false, "unknown", Array.Empty<string>(), Array.Empty<string>(), 0, "disabled");

        const string alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
        Span<byte> rand = stackalloc byte[20];
        RandomNumberGenerator.Fill(rand);
        var tokChars = new char[20];
        for (int i = 0; i < 20; i++) tokChars[i] = alphabet[rand[i] % alphabet.Length];
        var tok = new string(tokChars);

        for (int k = 1; k <= 2; k++)
        {
            await _http.SendAsync(new HttpProbeRequest(
                $"https://{tok}-{k}.d.ip.net.coffee/pixel.gif?x={RandomNumberGenerator.GetInt32(100000)}",
                route.RouteKind, route.ProxyUri, 3, true), ct);
        }

        if (_clock.Now >= deadline)
            return new DnsProbeOutcome(_clock.Now, true, "unknown", Array.Empty<string>(), Array.Empty<string>(), 0, "timeout");

        await _clock.DelayAsync(TimeSpan.FromMilliseconds(1200), ct);

        var servers = new List<string>();
        for (int i = 0; i < 3; i++)
        {
            var resp = await _http.SendAsync(new HttpProbeRequest(
                $"https://ip.net.coffee/api/dns/result/{tok}", route.RouteKind, route.ProxyUri, 6, true), ct);
            if (resp.Success)
            {
                try
                {
                    using var doc = JsonDocument.Parse(resp.Body);
                    if (doc.RootElement.TryGetProperty("dns_servers", out var arr) && arr.ValueKind == JsonValueKind.Array)
                    {
                        servers = arr.EnumerateArray()
                            .Where(x => x.ValueKind == JsonValueKind.String)
                            .Select(x => x.GetString()!)
                            .Where(x => IPAddress.TryParse(x, out _))
                            .Distinct(StringComparer.Ordinal)
                            .Take(30)
                            .ToList();
                    }
                }
                catch { }
            }
            if (servers.Count > 0 || _clock.Now >= deadline) break;
            await _clock.DelayAsync(TimeSpan.FromMilliseconds(800), ct);
        }

        if (servers.Count == 0)
            return new DnsProbeOutcome(_clock.Now, true, "unknown", Array.Empty<string>(), Array.Empty<string>(), 0, "no-resolver-observed");

        var geos = await _geo.LookupBatchAsync(servers, route, deadline, ct);
        var bad = new List<string>();
        int missing = 0;

        foreach (var s in servers)
        {
            if (!geos.TryGetValue(s, out var g) || !g.Found)
            {
                missing++;
                continue;
            }
            if (_config.Policy.DnsFailOnCn && string.Equals(g.CountryCode, "cn", StringComparison.OrdinalIgnoreCase))
                bad.Add("cn-resolver");
        }

        if (bad.Count > 0)
            return new DnsProbeOutcome(_clock.Now, true, "leak", servers, bad, missing, "cn-resolver-detected");
        if (missing > 0)
            return new DnsProbeOutcome(_clock.Now, true, "unknown", servers, bad, missing, "resolver-geo-incomplete");
        return new DnsProbeOutcome(_clock.Now, true, "ok", servers, bad, 0, "ok");
    }
}

/// <summary>
/// Preserve the installed process-scoped STUN rule. Never issue a UDP probe as the
/// service account's executable. Only the original, protected Node probe may send,
/// and only while the existing TUN rule is active. No Clash log lines are persisted.
/// </summary>
public sealed class WindowsStunProbeClient : IStunProbeClient
{
    private readonly GuardServiceConfig _config;
    private readonly IClock _clock;
    private const string Rule = @"((Network,udp) && (DstPort,19302) && (ProcessNameRegex,(?i)^node\.exe$))";
    private const string ScriptSha256 = "2A566542F72A1DCC85955CC762FFA3AC878297F3757003176976ADE576231548";

    public WindowsStunProbeClient(GuardServiceConfig config, IClock clock)
    {
        _config = config;
        _clock = clock;
    }

    public async Task<StunProbeOutcome> CheckAsync(
        IReadOnlyList<string> expectedHttpIps,
        Func<CancellationToken, Task<FirewallAuditOutcome>> auditFirewallAsync,
        DateTimeOffset deadline,
        CancellationToken ct)
    {
        StunProbeOutcome Unknown(string reason) => new(_clock.Now, true, "unknown", "", reason, false, false);
        if (!_config.Policy.WebRtcEnabled)
            return new StunProbeOutcome(_clock.Now, false, "unknown", "", "disabled", false, false);
        if (_config.Policy.StunServer != "stun.l.google.com" || _config.Policy.StunPort != 19302)
            return Unknown("unsupported-stun-policy");
        if ((deadline - _clock.Now).TotalSeconds < 7)
            return Unknown("stun-timeout");

        try
        {
            var node = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "nodejs", "node.exe");
            var script = Path.Combine(AppContext.BaseDirectory, "probe-stun.mjs");
            foreach (var path in new[] { node, script })
            {
                if (SafeFileReader.HasReparsePointInPath(path) ||
                    !WindowsHostSecurityInspector.IsAdminOnlyWritableDirectory(Path.GetDirectoryName(path)!) ||
                    !WindowsHostSecurityInspector.IsAdminOnlyWritableFile(path))
                    return Unknown("stun-helper-untrusted");
            }
            if (new FileInfo(script).Length > 32768 ||
                Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(script))) != ScriptSha256)
                return Unknown("stun-helper-integrity");

            var pipes = Directory.GetFiles(@"\\.\pipe\", "verge-mihomo-production-*")
                .Select(Path.GetFileName)
                .Where(n => n is not null && Regex.IsMatch(n, @"^verge-mihomo-production-[a-f0-9]{64}$", RegexOptions.IgnoreCase))
                .ToArray();
            if (pipes.Length != 1) return Unknown("stun-controller-unverified");

            using var client = OpenPipeClient(pipes[0]!);
            using (var check = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                check.CancelAfter(TimeSpan.FromSeconds(2));
                if (!await IsProtectedAsync(client, check.Token))
                    return Unknown("stun-rule-unverified");
            }

            using var observe = CancellationTokenSource.CreateLinkedTokenSource(ct);
            observe.CancelAfter(TimeSpan.FromSeconds(10));
            var rejects = new System.Collections.Concurrent.ConcurrentQueue<(int Port, string Destination)>();
            var watch = WatchAsync(client, rejects, observe.Token);
            string output;
            try
            {
                // As with the original probe, allow the live log feed to subscribe first.
                await Task.Delay(180, observe.Token);
                if (watch.IsCompleted) return Unknown("stun-observer-unavailable");
                output = await ProbeNodeAsync(node, observe.Token);
            }
            finally
            {
                observe.Cancel();
                try { await watch; } catch { }
            }

            using var doc = JsonDocument.Parse(output);
            var root = doc.RootElement;
            var result = root.GetProperty("result");
            if (result.TryGetProperty("timeout", out var timeout) && timeout.ValueKind == JsonValueKind.True)
            {
                var port = root.GetProperty("port").GetInt32();
                var ip = root.GetProperty("address").GetString();
                if (port <= 0 || !IPAddress.TryParse(ip, out _) ||
                    !rejects.Any(r => r.Port == port && (r.Destination == "stun.l.google.com" || r.Destination == ip)))
                    return Unknown("stun-timeout");

                var fw = await auditFirewallAsync(ct);
                if (fw.Status == "ok" && fw.Ipv4 && fw.Ipv6 && fw.Udp)
                    return new StunProbeOutcome(_clock.Now, true, "blocked", "", "clash-reject", true, true);
                return new StunProbeOutcome(_clock.Now, true, "unknown", "", "firewall-unverified", true, false);
            }
            if (!result.GetProperty("ok").GetBoolean()) return Unknown("stun-unavailable");
            var mapped = result.GetProperty("mapped").GetProperty("ip").GetString() ?? "";
            if (!GuardPolicyConfig.IsPublicIpv4(mapped)) return Unknown("no-public-mapping");
            if (expectedHttpIps.Count == 0) return Unknown("no-reference");
            if (expectedHttpIps.Contains(mapped, StringComparer.Ordinal))
                return new StunProbeOutcome(_clock.Now, true, "protected", mapped, "maps-to-tunnel-exit", false, false);
            return new StunProbeOutcome(_clock.Now, true, "unknown", mapped, "stun-mismatch", false, false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (OperationCanceledException) { return Unknown("stun-timeout"); }
        catch { return Unknown("stun-unavailable"); }
    }

    // Local pipe only. Do not offer the service token to the interactive desktop's pipe server.
    private static HttpClient OpenPipeClient(string pipeName) => new(new SocketsHttpHandler
    {
        UseProxy = false, AllowAutoRedirect = false, UseCookies = false,
        ConnectCallback = async (_, ct) =>
        {
            var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous);
            try { await pipe.ConnectAsync(650, ct); return pipe; }
            catch { pipe.Dispose(); throw; }
        }
    })
    {
        BaseAddress = new Uri("http://localhost/"),
        MaxResponseContentBufferSize = 8 * 1024 * 1024
    };

    private static async Task<bool> IsProtectedAsync(HttpClient client, CancellationToken ct)
    {
        using var config = JsonDocument.Parse(await client.GetByteArrayAsync("configs", ct));
        var cfg = config.RootElement;
        if (cfg.GetProperty("mode").GetString() != "rule" || !cfg.GetProperty("tun").GetProperty("enable").GetBoolean())
            return false;

        using var rules = JsonDocument.Parse(await client.GetByteArrayAsync("rules", ct));
        foreach (var item in rules.RootElement.GetProperty("rules").EnumerateArray())
        {
            var type = item.GetProperty("type").GetString();
            var payload = item.GetProperty("payload").GetString() ?? "";
            if (item.GetProperty("proxy").GetString() == "REJECT")
            {
                if (type == "AND" && payload == Rule) return true;
                continue;
            }
            // An earlier rule that might take this traffic prevents probing.
            if (type == "DomainSuffix" && payload.Length > 0 &&
                !"stun.l.google.com".EndsWith(payload, StringComparison.OrdinalIgnoreCase))
                continue;
            return false;
        }
        return false;
    }

    private static async Task WatchAsync(HttpClient client,
        System.Collections.Concurrent.ConcurrentQueue<(int Port, string Destination)> rejects, CancellationToken ct)
    {
        using var response = await client.GetAsync("logs?level=info", HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.StatusCode != HttpStatusCode.OK) return;
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var buffer = new char[1024];
        var line = new StringBuilder();
        while (!ct.IsCancellationRequested && rejects.Count < 32)
        {
            int count = await reader.ReadAsync(buffer.AsMemory(), ct);
            if (count == 0) break;
            for (int i = 0; i < count; ++i)
            {
                if (buffer[i] != '\n')
                {
                    if (line.Length < 8192) line.Append(buffer[i]);
                    continue;
                }
                try
                {
                    using var doc = JsonDocument.Parse(line.ToString());
                    if (!doc.RootElement.TryGetProperty("payload", out var field) || field.ValueKind != JsonValueKind.String)
                        continue;
                    var payload = field.GetString()!;
                    if (!payload.EndsWith(" match AND(" + Rule + ") using REJECT", StringComparison.Ordinal))
                        continue;
                    var match = Regex.Match(payload, @"^\[UDP\] [\d.]+:(\d+)\(node\.exe\) --> (\S+):19302 ",
                        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                    if (match.Success && int.TryParse(match.Groups[1].Value, out var port))
                        rejects.Enqueue((port, match.Groups[2].Value));
                }
                catch (JsonException) { }
                finally { line.Clear(); }
            }
        }
    }

    // Invoke only the original exported probe(), not the JS pipe client. No dynamic JS or input.
    private const string NodeMain = """
        import { probe } from './probe-stun.mjs';
        import dgram from 'node:dgram';
        import dns from 'node:dns';
        let port = 0, address = '';
        const result = await probe('stun.l.google.com', 19302, 6000, {
          lookup(name, options, callback) {
            dns.lookup(name, options, (err, ip) => { address = ip || ''; callback(err, ip); });
          },
          createSocket(type) {
            const socket = dgram.createSocket(type);
            socket.once('listening', () => { port = socket.address().port; });
            return socket;
          }
        });
        process.stdout.write(JSON.stringify({port, address, result}), () => process.exit(0));
        """;

    private static async Task<string> ProbeNodeAsync(string node, CancellationToken ct)
    {
        var start = new ProcessStartInfo(node)
        {
            WorkingDirectory = AppContext.BaseDirectory,
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.Environment.Clear();
        start.Environment["SystemRoot"] = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        start.Environment["PATH"] = Environment.SystemDirectory;
        start.ArgumentList.Add("--input-type=module");
        start.ArgumentList.Add("--eval");
        start.ArgumentList.Add(NodeMain);
        using var proc = Process.Start(start) ?? throw new InvalidOperationException();
        proc.StandardInput.Close();
        var result = proc.StandardOutput.ReadToEndAsync(ct);
        var errors = proc.StandardError.ReadToEndAsync(ct);
        try
        {
            await proc.WaitForExitAsync(ct);
            await errors;
            if (proc.ExitCode != 0) throw new InvalidOperationException();
            return await result;
        }
        finally
        {
            if (!proc.HasExited) try { proc.Kill(); } catch { }
        }
    }
}
