using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using NetLabs;

namespace NetLabsHome;

/// <summary>
/// Every query, kept on disk for the days the settings say (30 unless changed; 0 keeps none): one file of JSON lines a
/// day (querylog/2026-11-28.jsonl), written once a second off the DNS path, the older files deleted. The dashboard's
/// numbers are kept apart (DnsStats).
/// </summary>
public sealed class QueryLog
{
    /// <summary>Days kept on disk, from the settings (DnsFilter sets it); 0: none, only the last 1000 in memory.</summary>
    public static volatile int Days = 30;
    public static readonly string Folder = Path.Combine(Store.Folder, "querylog");
    // A full queue drops the oldest line rather than slow the answers or grow without end.
    readonly Channel<QueryEntry> pending = Channel.CreateBounded<QueryEntry>(new BoundedChannelOptions(50_000) { FullMode = BoundedChannelFullMode.DropOldest });

    /// <summary>A line of the log: short names, since there are many.</summary>
    public sealed record Line(DateTime t, string n, string ty, string? b, double ms, bool na, string? c, bool ca, bool l, string? no = null)
    {
        public static Line Of(QueryEntry e) => new(e.Time, e.Name, e.Type, e.BlockedBy, Math.Round(e.Ms, 1), e.NoAnswer, e.Client?.ToString(), e.Cached, e.Local, e.Note);
    }

    public void Add(QueryEntry e) => pending.Writer.TryWrite(e);

    public async Task Run(CancellationToken stop)
    {
        Directory.CreateDirectory(Folder);
        var pruned = DateTime.MinValue;
        var lines = new List<string>();
        while (!stop.IsCancellationRequested)
        {
            if (pruned != DateTime.Today) { Prune(); pruned = DateTime.Today; }
            try { await Task.Delay(1000, stop); } catch (OperationCanceledException) { }
            while (pending.Reader.TryRead(out var e)) if (Days > 0) lines.Add(JsonSerializer.Serialize(Line.Of(e)));
            if (lines.Count == 0) continue;
            try
            {
                // ponytail: the last second before midnight lands in the new day's file
                File.AppendAllLines(PathFor(DateTime.Now), lines);
                lines.Clear();
            }
            catch (IOException x) { Console.WriteLine("Query log: " + x.Message); if (lines.Count > 50_000) lines.Clear(); }
        }
    }

    static string PathFor(DateTime day) => Path.Combine(Folder, day.ToString("yyyy-MM-dd") + ".jsonl");

    /// <summary>The days older than the settings keep deleted; all of them when they keep none.</summary>
    public static void Prune(bool all = false)
    {
        if (!Directory.Exists(Folder)) return;
        foreach (var f in Directory.EnumerateFiles(Folder, "*.jsonl"))
            if (all || Days == 0 || (DateTime.TryParse(Path.GetFileNameWithoutExtension(f), out var day) && day < DateTime.Today.AddDays(-Days)))
                try { File.Delete(f); } catch (IOException) { }
    }

    /// <summary>The log emptied: the queries not written yet and every day on disk.</summary>
    public void Clear()
    {
        while (pending.Reader.TryRead(out _)) { }
        Prune(all: true);
    }

    /// <summary>
    /// The lines older than <paramref name="before"/>, newest first, from the files on disk, each file read from its end
    /// as far as the page needs: a month's search never holds a day's file whole (tens of MB as text).
    /// ponytail: a search reads every day kept; an index when searches over a month get slow
    /// </summary>
    public static IEnumerable<Line> Older(DateTime before)
    {
        for (var day = before.Date; Days > 0 && day >= DateTime.Today.AddDays(-Days); day = day.AddDays(-1))
        {
            FileStream file;
            // today's is written to meanwhile: shared for writing
            try { file = new FileStream(PathFor(day), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
            catch (IOException) { continue; }   // none that day, or not readable now
            foreach (string text in LinesFromEnd(file))
            {
                Line? line;
                try { line = JsonSerializer.Deserialize<Line>(text); } catch (JsonException) { continue; }   // a line cut by a power cut
                if (line is { n: not null, ty: not null } && line.t < before) yield return line;
            }
        }
    }

    /// <summary>A file's lines, the last first, read from its end 64 KB at a time; the file is closed at the end.</summary>
    static IEnumerable<string> LinesFromEnd(FileStream file)
    {
        using (file)
        {
            var block = new byte[64 * 1024];
            byte[] rest = [];   // the end of the line that starts in an earlier block
            for (long end = file.Length; end > 0;)
            {
                int n = (int)Math.Min(block.Length, end);
                end -= n;
                file.Position = end;
                file.ReadExactly(block, 0, n);
                var chunk = new byte[n + rest.Length];
                Buffer.BlockCopy(block, 0, chunk, 0, n);
                Buffer.BlockCopy(rest, 0, chunk, n, rest.Length);
                int stop = chunk.Length;
                for (int i = chunk.Length - 1; i >= 0; i--)
                    if (chunk[i] == (byte)'\n')
                    {
                        if (stop > i + 1) yield return Encoding.UTF8.GetString(chunk, i + 1, stop - i - 1);
                        stop = i;
                    }
                rest = chunk[..stop];
            }
            if (rest.Length > 0) yield return Encoding.UTF8.GetString(rest);
        }
    }
}
