using System.Text.Json;
using NetLabs;

namespace NetLabsHome;

/// <summary>
/// What the dashboard counts beside Net Labs' own numbers (DnsStats), day by day for 30 days: queries and blocks per
/// device, answers and time per upstream server, and how many names were made safe, blocked as a service, blocked by
/// the hours without internet, or answered from the cache. Saved next to the settings, with the other numbers.
/// </summary>
public sealed class HomeStats
{
    public sealed class Day
    {
        public DateTime Date { get; set; }
        /// <summary>Device address → queries, blocked.</summary>
        public Dictionary<string, long[]> Devices { get; set; } = [];
        /// <summary>Upstream server → answers, milliseconds in all.</summary>
        public Dictionary<string, double[]> Upstreams { get; set; } = [];
        public long SafeSearch { get; set; }
        public long Services { get; set; }
        public long Offline { get; set; }
        public long Cached { get; set; }
    }

    public List<Day> Days { get; set; } = [];

    const int DevicesPerDay = 2000;
    static int KeepDays => DnsStats.KeepDays;
    static readonly string File_ = Path.Combine(Store.Folder, "stats-home.json");
    readonly Lock gate = new();

    public void Record(QueryEntry e)
    {
        lock (gate)
        {
            var today = e.Time.Date;
            if (Days.Count == 0 || Days[^1].Date != today)
            {
                Days.Add(new Day { Date = today });
                Days.RemoveAll(d => d.Date < today.AddDays(1 - KeepDays));
            }
            var day = Days[^1];
            if (e.Client is { } client && (day.Devices.TryGetValue(client.ToString(), out var counts) || day.Devices.Count < DevicesPerDay))
            {
                counts ??= day.Devices[client.ToString()] = new long[2];
                counts[0]++;
                if (e.IsBlocked) counts[1]++;
            }
            if (e.Upstream is { } upstream)
            {
                if (!day.Upstreams.TryGetValue(upstream, out var u)) u = day.Upstreams[upstream] = new double[2];
                u[0]++; u[1] += e.Ms;
            }
            if (e.Note == "safe search") day.SafeSearch++;
            if (e.BlockedBy == Policy.OfflineList) day.Offline++;
            else if (e.BlockedBy?.StartsWith("Blocked service: ", StringComparison.Ordinal) == true) day.Services++;
            if (e.Cached) day.Cached++;
        }
    }

    public sealed record Summary(List<(string Address, long Queries, long Blocked)> Devices, List<(string Address, long Answers, double AverageMs)> Upstreams,
        long SafeSearch, long Services, long Offline, long Cached);

    /// <summary>Today (days = 1), or the last 7 or 30 days including today: the ten busiest devices, every upstream, the counts.</summary>
    public Summary For(int days, DateTime now)
    {
        lock (gate)
        {
            var period = Days.Where(d => d.Date >= now.Date.AddDays(1 - days)).ToList();
            var devices = period.SelectMany(d => d.Devices).GroupBy(d => d.Key)
                .Select(g => (g.Key, g.Sum(x => x.Value[0]), g.Sum(x => x.Value[1]))).OrderByDescending(d => d.Item2).Take(10).ToList();
            var upstreams = period.SelectMany(d => d.Upstreams).GroupBy(u => u.Key)
                .Select(g => (g.Key, (long)g.Sum(x => x.Value[0]), g.Sum(x => x.Value[1]) / Math.Max(1, g.Sum(x => x.Value[0])))).OrderByDescending(u => u.Item2).ToList();
            return new(devices, upstreams, period.Sum(d => d.SafeSearch), period.Sum(d => d.Services), period.Sum(d => d.Offline), period.Sum(d => d.Cached));
        }
    }

    public static HomeStats Load()
    {
        try { if (File.Exists(File_)) return JsonSerializer.Deserialize<HomeStats>(File.ReadAllText(File_)) is { } s && Sound(s) ? s : new(); }
        catch (Exception x) when (x is JsonException or IOException) { }   // numbers only: started again rather than stop the server
        return new();
    }

    /// <summary>What the dashboard counts on: no part missing, two numbers for each device and each upstream server.</summary>
    public static bool Sound(HomeStats s) =>
        s.Days is not null && s.Days.All(d => d is { Devices: not null, Upstreams: not null }
            && d.Devices.Values.All(v => v is { Length: 2 }) && d.Upstreams.Values.All(v => v is { Length: 2 }));

    public void Save()
    {
        string text;
        lock (gate) text = JsonSerializer.Serialize(this);
        try
        {
            File.WriteAllText(File_ + ".new", text);
            File.Move(File_ + ".new", File_, overwrite: true);
        }
        catch (IOException x) { Console.WriteLine("Statistics: " + x.Message); }
    }
}
