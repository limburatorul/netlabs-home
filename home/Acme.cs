using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetLabsHome;

public sealed class AcmeSettings
{
    /// <summary>The name the certificate is for, like dns.example.org; empty: none asked for.</summary>
    public string Domain { get; set; } = "";
    /// <summary>Where Let's Encrypt writes when a certificate is about to end (optional).</summary>
    public string Email { get; set; } = "";
    /// <summary>"http": Let's Encrypt looks on port 80 of the name; "cloudflare" or "duckdns": a TXT record made with the token.</summary>
    public string Proof { get; set; } = "http";
    /// <summary>Cloudflare's API token (Zone.DNS edit) or DuckDNS's token. Never given back.</summary>
    public string Token { get; set; } = "";
    /// <summary>The ACME account's key (PKCS#8, base64), made at the first certificate.</summary>
    public string AccountKey { get; set; } = "";
    public string AccountUrl { get; set; } = "";
    /// <summary>Let's Encrypt's own directory, or another ACME server's (its staging one for tries).</summary>
    public string Directory { get; set; } = "https://acme-v02.api.letsencrypt.org/directory";
}

/// <summary>
/// A certificate from Let's Encrypt for Encrypted DNS and the page, by ACME (RFC 8555), renewed when 30 days are left.
/// The proof that the name is this server's: a file on port 80 (http-01), or a TXT record (dns-01) made through
/// Cloudflare's or DuckDNS's API. The certificate and its key are written next to the settings, and Encrypted DNS
/// reads them from there (as it reads any certificate kept in a file).
/// </summary>
public sealed class Acme(Store store, EncryptedDns encrypted, BlockPage page)
{
    // RFC 8555 6.1: an ACME client names itself (Pebble, Let's Encrypt's test server, refuses one that doesn't)
    static readonly HttpClient web = new() { Timeout = TimeSpan.FromSeconds(30), DefaultRequestHeaders = { { "User-Agent", "NetLabsHome/" + typeof(Acme).Assembly.GetName().Version?.ToString(3) } } };
    public static string CertificateFile => Path.Combine(Store.Folder, "acme-certificate.pem");
    public static string KeyFile => Path.Combine(Store.Folder, "acme-key.pem");

    public string? State { get; private set; }
    public bool Working { get; private set; }
    readonly SemaphoreSlim one = new(1, 1);

    public static string? Problem(AcmeSettings s) =>
        !IsName(s.Domain) ? "The name the certificate is for, like dns.example.org: one this server is reached at from the internet."
        : s.Email.Length > 0 && (s.Email.Length > 200 || !s.Email.Contains('@') || s.Email.Any(char.IsWhiteSpace)) ? "The e-mail address doesn't read."
        : s.Proof is not ("http" or "cloudflare" or "duckdns") ? "How Let's Encrypt checks the name: http, cloudflare or duckdns."
        : s.Proof != "http" && s.Token.Length is 0 or > 300 ? "The API token of " + (s.Proof == "duckdns" ? "DuckDNS" : "Cloudflare") + " is needed."
        : s.Proof == "duckdns" && !s.Domain.EndsWith(".duckdns.org", StringComparison.OrdinalIgnoreCase) ? "With DuckDNS, the name ends in .duckdns.org."
        : !(Uri.TryCreate(s.Directory, UriKind.Absolute, out var u) && u.Scheme == "https") ? "The ACME directory is an https address."
        : null;

    static bool IsName(string s) => s.Length is > 3 and <= 253 && s.Contains('.') && !s.StartsWith('.') && !s.EndsWith('.')
        && s.Split('.').All(l => l.Length is > 0 and <= 63 && l.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') && l[0] != '-' && l[^1] != '-');

    /// <summary>Asks for a certificate now when there is none of ours, or it ends within 30 days; else nothing.</summary>
    public async Task Renew(bool force = false)
    {
        var s = store.Read(c => c.Acme);
        if (s.Domain.Length == 0 || !await one.WaitAsync(0)) return;
        try
        {
            if (!force && File.Exists(CertificateFile))
            {
                using var had = X509Certificate2.CreateFromPem(File.ReadAllText(CertificateFile));
                if (had.NotAfter > DateTime.Now.AddDays(30) && had.MatchesHostname(s.Domain)) return;
            }
            Working = true; State = "Asking Let's Encrypt for a certificate…";
            await Order(s);
            State = $"A certificate for {s.Domain} until {X509Certificate2.CreateFromPem(File.ReadAllText(CertificateFile)).NotAfter:d}. It is renewed by itself.";
            store.Change(c => { c.Encrypted.Certificate = CertificateFile; c.Encrypted.Key = KeyFile; c.Encrypted.Enabled = true; });
            encrypted.Apply();
        }
        catch (Exception x) when (x is HttpRequestException or TaskCanceledException or JsonException or InvalidOperationException or CryptographicException or IOException or SocketException or UnauthorizedAccessException)
        {
            State = "No certificate: " + x.Message;
            Console.WriteLine("Let's Encrypt: " + x.Message);
        }
        finally { Working = false; one.Release(); }
    }

    // ---------------- ACME, RFC 8555 ----------------

    static string B64(byte[] b) => Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    static string B64(string s) => B64(Encoding.UTF8.GetBytes(s));

    async Task Order(AcmeSettings s)
    {
        using var account = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (s.AccountKey.Length > 0) account.ImportPkcs8PrivateKey(Convert.FromBase64String(s.AccountKey), out _);
        else store.Change(c => c.Acme.AccountKey = Convert.ToBase64String(account.ExportPkcs8PrivateKey()));
        var p = account.ExportParameters(false);
        // the account key as a JWK, its members in the order the thumbprint needs (RFC 7638)
        string jwk = $$"""{"crv":"P-256","kty":"EC","x":"{{B64(p.Q.X!)}}","y":"{{B64(p.Q.Y!)}}"}""";
        string thumbprint = B64(SHA256.HashData(Encoding.UTF8.GetBytes(jwk)));

        var directory = JsonNode.Parse(await web.GetStringAsync(s.Directory))!;
        string nonce = await Nonce(directory);
        string? kid = s.AccountUrl.Length > 0 ? s.AccountUrl : null;

        async Task<(JsonNode? Body, HttpResponseMessage Response)> Post(string url, object? payload)
        {
            for (int attempt = 0; ; attempt++)
            {
                string header = kid is null
                    ? $$"""{"alg":"ES256","jwk":{{jwk}},"nonce":"{{nonce}}","url":"{{url}}"}"""
                    : $$"""{"alg":"ES256","kid":"{{kid}}","nonce":"{{nonce}}","url":"{{url}}"}""";
                string body = payload is null ? "" : B64(JsonSerializer.Serialize(payload));   // null: POST-as-GET
                string signed = B64(header) + "." + body;
                string jws = JsonSerializer.Serialize(new { @protected = B64(header), payload = body, signature = B64(account.SignData(Encoding.ASCII.GetBytes(signed), HashAlgorithmName.SHA256)) });
                // exactly application/jose+json: with "; charset=utf-8" after it, ACME servers refuse it
                var content = new StringContent(jws, Encoding.UTF8);
                content.Headers.ContentType = new("application/jose+json");
                var response = await web.PostAsync(url, content);
                if (response.Headers.TryGetValues("Replay-Nonce", out var n)) nonce = n.First();
                string text = await response.Content.ReadAsStringAsync();
                var node = text.Length > 0 && response.Content.Headers.ContentType?.MediaType?.Contains("json") == true ? JsonNode.Parse(text) : null;
                if (response.IsSuccessStatusCode) return (node ?? (text.Length > 0 ? JsonValue.Create(text) : null), response);
                if (node?["type"]?.GetValue<string>() == "urn:ietf:params:acme:error:badNonce" && attempt < 3) continue;   // a stale nonce: again with the new one
                throw new InvalidOperationException(node?["detail"]?.GetValue<string>() ?? $"Let's Encrypt answered {(int)response.StatusCode}.");
            }
        }

        if (kid is null)
        {
            var (_, made) = await Post(directory["newAccount"]!.GetValue<string>(), new Dictionary<string, object>
            {
                ["termsOfServiceAgreed"] = true,
                ["contact"] = s.Email.Length > 0 ? new[] { "mailto:" + s.Email } : Array.Empty<string>(),
            });
            kid = made.Headers.Location!.ToString();
            store.Change(c => c.Acme.AccountUrl = kid);
        }

        var (order, placed) = await Post(directory["newOrder"]!.GetValue<string>(), new { identifiers = new[] { new { type = "dns", value = s.Domain } } });
        string orderUrl = placed.Headers.Location!.ToString();
        foreach (var authorization in order!["authorizations"]!.AsArray().Select(a => a!.GetValue<string>()))
        {
            var (auth, _) = await Post(authorization, null);
            if (auth!["status"]!.GetValue<string>() == "valid") continue;
            string kind = s.Proof == "http" ? "http-01" : "dns-01";
            var challenge = auth["challenges"]!.AsArray().FirstOrDefault(c => c!["type"]!.GetValue<string>() == kind)
                ?? throw new InvalidOperationException($"Let's Encrypt offers no {kind} check for {s.Domain}.");
            string token = challenge["token"]!.GetValue<string>(), keyAuthorization = token + "." + thumbprint;
            await using var proof = await Prove(s, token, keyAuthorization);
            await Post(challenge["url"]!.GetValue<string>(), new { });
            await Until(async () => (await Post(authorization, null)).Body!, "the check of the name");
        }

        // the certificate's own key, and the request for it
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=" + s.Domain, key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder(); names.AddDnsName(s.Domain);
        request.CertificateExtensions.Add(names.Build());
        await Post(order["finalize"]!.GetValue<string>(), new { csr = B64(request.CreateSigningRequest()) });
        var done = await Until(async () => (await Post(orderUrl, null)).Body!, "the certificate");
        var (pem, _) = await Post(done["certificate"]!.GetValue<string>(), null);
        string chain = pem is JsonValue v ? v.GetValue<string>() : pem!.ToJsonString();
        File.WriteAllText(KeyFile + ".new", key.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(CertificateFile + ".new", chain);
        File.Move(KeyFile + ".new", KeyFile, overwrite: true);
        File.Move(CertificateFile + ".new", CertificateFile, overwrite: true);
    }

    static async Task<string> Nonce(JsonNode directory)
    {
        using var r = await web.SendAsync(new HttpRequestMessage(HttpMethod.Head, directory["newNonce"]!.GetValue<string>()));
        return r.Headers.GetValues("Replay-Nonce").First();
    }

    // An order or an authorization, asked again until it is valid (or failed), for up to two minutes.
    static async Task<JsonNode> Until(Func<Task<JsonNode>> read, string what)
    {
        for (int i = 0; i < 60; i++)
        {
            var node = await read();
            switch (node["status"]?.GetValue<string>())
            {
                case "valid": return node;
                case "invalid":
                    string? why = node["challenges"]?.AsArray().Select(c => c?["error"]?["detail"]?.GetValue<string>()).FirstOrDefault(d => d is not null)
                        ?? node["error"]?["detail"]?.GetValue<string>();
                    throw new InvalidOperationException($"Let's Encrypt refused {what}" + (why is null ? "." : ": " + why));
            }
            await Task.Delay(2000);
        }
        throw new InvalidOperationException($"Let's Encrypt took too long with {what}.");
    }

    // ---------------- the proof: a file on port 80, or a TXT record ----------------

    async Task<IAsyncDisposable> Prove(AcmeSettings s, string token, string keyAuthorization)
    {
        if (s.Proof == "http" && page.Holds80)
        {
            // port 80 is the page for blocked names' (or the interface's): the answer is given there, before anything else
            page.Challenge = Tuple.Create(token, keyAuthorization);
            return new Undo(() => { page.Challenge = null; return Task.CompletedTask; });
        }
        if (s.Proof == "http") return new ChallengeFile(token, keyAuthorization);
        string txt = B64(SHA256.HashData(Encoding.ASCII.GetBytes(keyAuthorization)));
        var record = s.Proof == "duckdns" ? await DuckDns(s, txt) : await Cloudflare(s, txt);
        State = "Waiting a minute for the TXT record to be seen…";
        await Task.Delay(TimeSpan.FromSeconds(60));
        return record;
    }

    /// <summary>Port 80 answering Let's Encrypt's one question, while the check lasts.</summary>
    sealed class ChallengeFile : IAsyncDisposable
    {
        readonly TcpListener listener = new(IPAddress.IPv6Any, 80);
        readonly CancellationTokenSource stop = new();

        public ChallengeFile(string token, string answer)
        {
            listener.Server.DualMode = true;
            try { listener.Start(); }
            catch (SocketException x) { throw new InvalidOperationException("Port 80 couldn't be opened (" + x.Message + "): another program holds it, or choose the DNS check."); }
            _ = Serve(token, answer);
        }

        async Task Serve(string token, string answer)
        {
            while (!stop.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(stop.Token); } catch (Exception) { return; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        try
                        {
                            client.ReceiveTimeout = 5000;
                            var stream = client.GetStream();
                            var buffer = new byte[2048];
                            int read = await stream.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                            string first = Encoding.ASCII.GetString(buffer, 0, read).Split('\n')[0];
                            bool asked = first.StartsWith("GET /.well-known/acme-challenge/" + token + " ", StringComparison.Ordinal);
                            string reply = asked
                                ? $"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {answer.Length}\r\nConnection: close\r\n\r\n{answer}"
                                : "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                            await stream.WriteAsync(Encoding.ASCII.GetBytes(reply));
                        }
                        catch (Exception x) when (x is IOException or SocketException or TimeoutException) { }
                    }
                });
            }
        }

        public ValueTask DisposeAsync() { stop.Cancel(); listener.Stop(); return ValueTask.CompletedTask; }
    }

    sealed class Undo(Func<Task> undo) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync() { try { await undo(); } catch (Exception x) when (x is HttpRequestException or TaskCanceledException) { } }
    }

    static async Task<IAsyncDisposable> DuckDns(AcmeSettings s, string txt)
    {
        string sub = s.Domain[..^".duckdns.org".Length].Split('.')[^1];
        string Url(string rest) => $"https://www.duckdns.org/update?domains={Uri.EscapeDataString(sub)}&token={Uri.EscapeDataString(s.Token)}&{rest}";
        if ((await web.GetStringAsync(Url("txt=" + txt))).Trim() != "OK") throw new InvalidOperationException("DuckDNS refused the TXT record: check the token.");
        return new Undo(() => web.GetStringAsync(Url("txt=&clear=true")));
    }

    static async Task<IAsyncDisposable> Cloudflare(AcmeSettings s, string txt)
    {
        const string Api = "https://api.cloudflare.com/client/v4/";
        async Task<JsonNode> Call(HttpMethod method, string path, object? body = null)
        {
            using var r = new HttpRequestMessage(method, Api + path) { Content = body is null ? null : JsonContent(body) };
            r.Headers.Authorization = new("Bearer", s.Token);
            using var response = await web.SendAsync(r);
            var node = JsonNode.Parse(await response.Content.ReadAsStringAsync())!;
            if (node["success"]?.GetValue<bool>() != true)
                throw new InvalidOperationException("Cloudflare: " + (node["errors"]?.AsArray().FirstOrDefault()?["message"]?.GetValue<string>() ?? $"it answered {(int)response.StatusCode}"));
            return node;
        }
        // the zone: the longest ending of the name that Cloudflare has
        var labels = s.Domain.Split('.');
        string? zone = null;
        for (int i = 0; i < labels.Length - 1 && zone is null; i++)
            zone = (await Call(HttpMethod.Get, "zones?name=" + string.Join('.', labels[i..])))["result"]!.AsArray().FirstOrDefault()?["id"]?.GetValue<string>();
        if (zone is null) throw new InvalidOperationException("Cloudflare has no zone for " + s.Domain + " that the token can see.");
        var made = await Call(HttpMethod.Post, $"zones/{zone}/dns_records", new { type = "TXT", name = "_acme-challenge." + s.Domain, content = txt, ttl = 60 });
        string id = made["result"]!["id"]!.GetValue<string>();
        return new Undo(() => Call(HttpMethod.Delete, $"zones/{zone}/dns_records/{id}"));
    }

    static StringContent JsonContent(object body) => new(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
}
