using System.IO;
using System.Text.Json;

namespace NetLabs;

/// <summary>What the dashboard shows for a period.</summary>
public sealed record DnsSummary(
    long Queries, long Blocked, double AverageMs,
    float[] QuerySeries, float[] BlockedSeries, float[] MsSeries,
    List<(string Name, int Count)> TopQueried, List<(string Name, int Count)> TopBlocked, List<(string Name, int Count)> ByList);

/// <summary>
/// AdGuard Home's dashboard numbers, kept 30 days and saved next to the settings: queries, blocked and time to answer
/// hour by hour (for the curves), and which names were asked, which were blocked and by which list, day by day.
/// Periods are calendar days (today, the last 7, the last 30), so the per-day counts give them exactly.
/// </summary>
public sealed class DnsStats
{
    public const int TopPerDay = 2000;
    /// <summary>Days the numbers are kept: 30, or 90 where Net Labs Home is set so.</summary>
    public static int KeepDays = 30;

    public sealed class Hour
    {
        public DateTime Start { get; set; }
        public int Queries { get; set; }
        public int Blocked { get; set; }
        /// <summary>Time to answer, all queries of the hour added up, in milliseconds.</summary>
        public double Ms { get; set; }
    }

    public sealed class Day
    {
        public DateTime Date { get; set; }
        public Dictionary<string, int> Queried { get; set; } = [];
        public Dictionary<string, int> Blocked { get; set; } = [];
        public Dictionary<string, int> Lists { get; set; } = [];
    }

    public List<Hour> Hours { get; set; } = [];
    public List<Day> Days { get; set; } = [];

    readonly object gate = new();
    static readonly string File_ = Path.Combine(Settings.Folder, "dns-stats.json");

    /// <summary>One answered query. Called from the DNS server's threads.</summary>
    public void Record(string name, string? blockedBy, double ms, DateTime now)
    {
        lock (gate)
        {
            var hourStart = now.Date.AddHours(now.Hour);
            if (Hours.Count == 0 || Hours[^1].Start != hourStart) Hours.Add(new Hour { Start = hourStart });
            var h = Hours[^1];
            h.Queries++;
            h.Ms += ms;
            if (blockedBy is not null) h.Blocked++;

            if (Days.Count == 0 || Days[^1].Date != now.Date) NewDay(now.Date);
            var d = Days[^1];
            Count(d.Queried, name);
            if (blockedBy is not null) { Count(d.Blocked, name); Count(d.Lists, blockedBy); }
        }
    }

    void NewDay(DateTime date)
    {
        // ponytail: a finished day keeps only its top names, so a 30-day top is exact for anything asked often and
        // drops the long tail of names asked a few times; keep more per day if that tail ever matters.
        if (Days.Count > 0)
        {
            var last = Days[^1];
            last.Queried = Top(last.Queried, TopPerDay).ToDictionary();
            last.Blocked = Top(last.Blocked, TopPerDay).ToDictionary();
        }
        Days.Add(new Day { Date = date });
        Days.RemoveAll(x => x.Date <= date.AddDays(-KeepDays));
        Hours.RemoveAll(x => x.Start <= date.AddDays(-KeepDays));
    }

    static void Count(Dictionary<string, int> d, string key) => d[key] = d.GetValueOrDefault(key) + 1;

    static IEnumerable<KeyValuePair<string, int>> Top(Dictionary<string, int> d, int n) =>
        d.OrderByDescending(x => x.Value).ThenBy(x => x.Key, StringComparer.Ordinal).Take(n);

    /// <summary>
    /// Today (<paramref name="days"/> = 1), or the last 7 or 30 days including today. Curves: by the hour for up to a
    /// week, by the day beyond.
    /// </summary>
    public DnsSummary Summary(int days, DateTime now)
    {
        lock (gate)
        {
            var from = now.Date.AddDays(1 - days);
            var hours = Hours.Where(h => h.Start >= from).ToList();
            bool daily = days > 7;
            // up to the current hour: the hours still to come today aren't zero, they haven't happened
            int points = daily ? days : (int)(now - from).TotalHours + 1;
            float[] q = new float[points], b = new float[points], ms = new float[points], n = new float[points];
            foreach (var h in hours)
            {
                int i = daily ? (h.Start.Date - from).Days : (int)(h.Start - from).TotalHours;
                if (i < 0 || i >= points) continue;
                q[i] += h.Queries; b[i] += h.Blocked; ms[i] += (float)h.Ms; n[i] += h.Queries;
            }
            for (int i = 0; i < points; i++) ms[i] = n[i] > 0 ? ms[i] / n[i] : 0;

            long queries = hours.Sum(h => (long)h.Queries), blocked = hours.Sum(h => (long)h.Blocked);
            double average = queries > 0 ? hours.Sum(h => h.Ms) / queries : 0;

            var inPeriod = Days.Where(d => d.Date >= from).ToList();
            List<(string, int)> Merge(Func<Day, Dictionary<string, int>> pick, int n2)
            {
                var all = new Dictionary<string, int>();
                foreach (var d in inPeriod) foreach (var (k, v) in pick(d)) all[k] = all.GetValueOrDefault(k) + v;
                return Top(all, n2).Select(x => (x.Key, x.Value)).ToList();
            }
            return new DnsSummary(queries, blocked, average, q, b, ms,
                Merge(d => d.Queried, 10), Merge(d => d.Blocked, 10), Merge(d => d.Lists, 20));
        }
    }

    public void Clear()
    {
        lock (gate) { Hours.Clear(); Days.Clear(); }
        Save();
    }

    /// <summary>
    /// The statistics saved last time; none yet, or damaged, and counting starts again. The file is among the user's own,
    /// where any of their programs can write: anything Net Labs wouldn't have written (too big, parts missing, counts
    /// below zero, impossible times) counts as damaged, rather than stopping Net Labs, and the Blocker with it.
    /// </summary>
    public static DnsStats Load()
    {
        try
        {
            // Over MaxFile, or a link to another file: IOException, damaged.
            return UserFile.Read(File_, MaxFile) is { } json && JsonSerializer.Deserialize<DnsStats>(json) is { } s && Sound(s) ? s : new();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return new(); }
    }

    const long MaxFile = 64L << 20;   // 30 days of statistics are a few megabytes

    static bool Sound(DnsStats s) =>
        s.Hours is not null && s.Days is not null
        && s.Hours.All(h => h is not null && h.Queries >= 0 && h.Blocked >= 0 && h.Blocked <= h.Queries && h.Ms >= 0 && h.Ms <= 1e12)
        && s.Days.All(d => d is { Queried: not null, Blocked: not null, Lists: not null }
                           && d.Queried.Values.All(v => v >= 0) && d.Blocked.Values.All(v => v >= 0) && d.Lists.Values.All(v => v >= 0));

    /// <summary>Writes the statistics; a refused write (read-only or locked file, a link) is left for the next save, never a crash.</summary>
    public void Save()
    {
        string json;
        lock (gate) json = JsonSerializer.Serialize(this);
        try { UserFile.Write(File_, json); }   // in the user's folder: with their rights, never through a link
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}
