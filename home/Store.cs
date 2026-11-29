using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace NetLabsHome;

/// <summary>What Net Labs Home keeps: the admin password's hash, the keys Net Labs uses to manage it, the settings.</summary>
public sealed class Config
{
    public string? PasswordHash { get; set; }
    public string? PasswordSalt { get; set; }
    public int PasswordIterations { get; set; }
    public int WebPort { get; set; } = 3000;
    /// <summary>Networks allowed besides the private ones (CIDR, like 203.0.113.0/24).</summary>
    public List<string> AllowedNetworks { get; set; } = [];
    public List<ApiKey> ApiKeys { get; set; } = [];
    /// <summary>
    /// The DNS servers asked for the names the lists don't block, in order (Upstream.Parse's forms). Encrypted by
    /// default, so the internet provider sees no names; by address, so a network that answers 0.0.0.0 for DoH
    /// servers' names (some routers and filters do) doesn't stop them.
    /// </summary>
    public List<string> Upstreams { get; set; } = ["https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query"];
    /// <summary>Net Labs' defaults (Settings.cs there): the AdGuard DNS filter, HaGeZi's two recommended, its encrypted-DNS list off.</summary>
    public List<NetLabs.FilterList> Lists { get; set; } =
    [
        new() { Name = "AdGuard DNS filter", Source = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt" },
        new() { Name = "HaGeZi Multi PRO", Source = HaGeZi + "pro.txt" },
        new() { Name = "HaGeZi Threat Intelligence Feeds", Source = HaGeZi + "tif.medium.txt" },
        new() { Name = "HaGeZi encrypted DNS servers (browsers' own DNS)", Source = HaGeZi + "doh.txt", Enabled = false },
    ];
    public string CustomRules { get; set; } = "";
    /// <summary>Names this filter answers itself, hosts-file style: "192.168.1.10 nas.home".</summary>
    public string LocalRecords { get; set; } = "";
    /// <summary>Blocking off until then (DateTime.MaxValue: until turned back on); null when it blocks.</summary>
    public DateTime? PausedUntil { get; set; }
    /// <summary>Names given to devices on the Clients page, by address.</summary>
    public Dictionary<string, string> DeviceNames { get; set; } = [];
    /// <summary>Days the query log is kept on disk: 0 (not kept), 1, 7, 30 or 90.</summary>
    public int LogDays { get; set; } = 30;
    /// <summary>Blocked services, safe search and hours for every device that has no settings of its own.</summary>
    public Policy Home { get; set; } = new();
    /// <summary>Sets of devices with settings of their own in place of the home's.</summary>
    public List<Profile> Profiles { get; set; } = [];
    /// <summary>The profile each device is in: by its MAC address (aa:bb:cc:dd:ee:ff) when known, else by its IP address.</summary>
    public Dictionary<string, string> Devices { get; set; } = [];
    /// <summary>Services of the home's own, beside the ones Net Labs Home knows.</summary>
    public List<CustomService> CustomServices { get; set; } = [];
    /// <summary>Names asked of another server, one per line: "lan 192.168.1.1" asks the router for every name under .lan.</summary>
    public string Forwards { get; set; } = "";
    public EncryptedSettings Encrypted { get; set; } = new();
    public DhcpSettings Dhcp { get; set; } = new();
    public static readonly int[] LogDayChoices = [0, 1, 7, 30, 90];
    const string HaGeZi = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/";
}

/// <summary>A key a Net Labs window manages this server with. Only its SHA-256 is kept: the key is shown once.</summary>
public sealed class ApiKey
{
    public string Name { get; set; } = "";
    public string Hash { get; set; } = "";
    public DateTime Created { get; set; }
}

/// <summary>
/// The data folder: $STATE_DIRECTORY (systemd's StateDirectory=, /var/lib/netlabs-home; the Docker image sets /data),
/// else "data" beside the binary for a run by hand. config.json there is readable by its owner only.
/// </summary>
public sealed class Store
{
    public static readonly string Folder = Environment.GetEnvironmentVariable("STATE_DIRECTORY") is { Length: > 0 } s
        ? (OperatingSystem.IsWindows() ? s : s.Split(':')[0])   // systemd lists several folders with ':' between them
        : Path.Combine(AppContext.BaseDirectory, "data");
    static readonly string File_ = Path.Combine(Folder, "config.json");
    static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    readonly Lock gate = new();

    public Config Config { get; private set; } = new();
    public bool NeedsSetup => Config.PasswordHash is null;
    int? portSet;
    /// <summary>The interface's port: NETLABS_HOME_WEB_PORT when set (it is not saved), else the settings' (3000).</summary>
    public int WebPort => portSet ?? Config.WebPort;

    public static Store Load()
    {
        var store = new Store();
        Directory.CreateDirectory(Folder);
        if (File.Exists(File_))
            // A damaged file stops the start rather than reopening setup to whoever reaches the page first.
            store.Config = JsonSerializer.Deserialize<Config>(File.ReadAllText(File_))
                ?? throw new InvalidDataException($"{File_} is empty: fix it, or delete it to set Net Labs Home up again.");
        if (Environment.GetEnvironmentVariable("NETLABS_HOME_WEB_PORT") is { } p && int.TryParse(p, out int port) && port is > 0 and < 65536)
            store.portSet = port;
        return store;
    }

    /// <summary>Changes the settings and writes them whole: to a new file, then over the old, so a crash leaves one or the other.</summary>
    public void Change(Action<Config> change)
    {
        lock (gate)
        {
            change(Config);
            string temp = File_ + ".new";
            File.WriteAllText(temp, JsonSerializer.Serialize(Config, Indented));
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(temp, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(temp, File_, overwrite: true);
        }
    }

    /// <summary>Reads the settings under the same lock as <see cref="Change"/>: requests run side by side.</summary>
    public T Read<T>(Func<Config, T> read) { lock (gate) return read(Config); }

    // ---------------- the password ----------------

    const int Iterations = 600_000;   // OWASP's figure for PBKDF2-HMAC-SHA256

    public void SetPassword(string password) => Change(c =>
    {
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        c.PasswordSalt = Convert.ToBase64String(salt);
        c.PasswordIterations = Iterations;
        c.PasswordHash = Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32));
    });

    public bool CheckPassword(string password)
    {
        var c = Config;
        if (c.PasswordHash is null || c.PasswordSalt is null) return false;
        byte[] got = Rfc2898DeriveBytes.Pbkdf2(password, Convert.FromBase64String(c.PasswordSalt), c.PasswordIterations, HashAlgorithmName.SHA256, 32);
        return CryptographicOperations.FixedTimeEquals(got, Convert.FromBase64String(c.PasswordHash));
    }

    // ---------------- keys for Net Labs ----------------

    /// <summary>A new key under that name (replacing one of the same name); the key itself is returned once, never kept.</summary>
    public string AddKey(string name)
    {
        string key = "nlh_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(24));
        Change(c =>
        {
            c.ApiKeys.RemoveAll(k => k.Name == name);
            c.ApiKeys.Add(new ApiKey { Name = name, Hash = Sha(key), Created = DateTime.UtcNow });
        });
        return key;
    }

    public bool RemoveKey(string name)
    {
        bool had = false;
        Change(c => had = c.ApiKeys.RemoveAll(k => k.Name == name) > 0);
        return had;
    }

    public bool CheckKey(string key)
    {
        byte[] hash = Encoding.ASCII.GetBytes(Sha(key));
        return Config.ApiKeys.Any(k => CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(k.Hash), hash));
    }

    static string Sha(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    // ---------------- who may reach it ----------------

    // The home network's addresses: loopback, the private ranges, link-local, unique-local IPv6, and 100.64/10
    // (Tailscale and carrier NAT). Anything else is refused, so a forwarded port doesn't open the server to the internet.
    static readonly IPNetwork[] Private =
    [
        IPNetwork.Parse("127.0.0.0/8"), IPNetwork.Parse("10.0.0.0/8"), IPNetwork.Parse("172.16.0.0/12"), IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("169.254.0.0/16"), IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("::1/128"), IPNetwork.Parse("fc00::/7"), IPNetwork.Parse("fe80::/10"),
    ];

    public bool Allows(IPAddress? address)
    {
        if (address is null) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (Private.Any(n => n.Contains(address))) return true;
        foreach (string cidr in Config.AllowedNetworks)
            if (IPNetwork.TryParse(cidr, out var n) && n.Contains(address)) return true;
        return false;
    }
}
