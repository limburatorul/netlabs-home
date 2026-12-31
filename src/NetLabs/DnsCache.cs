using System.Buffers.Binary;
using System.Collections.Concurrent;

namespace NetLabs;

/// <summary>
/// Upstream answers kept for as long as their records say (a day at most), so a name asked again is answered at once,
/// as AdGuard Home and Pi-hole do. Kept per name, type, class and the DNSSEC bits asked for; an answer given from here
/// has its TTLs counted down. Answers that are errors other than "no such name", truncated, or with nothing that says
/// how long they hold are not kept. Net Labs Home's; Net Labs leaves this to Windows' own cache.
/// </summary>
public sealed class DnsCache
{
    const long MaxBytes = 4 << 20;   // AdGuard Home's default size
    const uint MaxTtl = 86400;
    /// <summary>
    /// "No such name" holds a minute at most, whatever the zone says (half an hour at Cloudflare): a name asked just
    /// before it was made would stay missing all that time.
    /// </summary>
    const uint MaxNoSuchName = 60;
    /// <summary>
    /// An answer past its time is still given, for up to 12 hours more, and marked stale so the server asks again behind
    /// it (Net Labs Home's "answers kept while they are renewed"): no wait for a name asked once an hour.
    /// </summary>
    public volatile bool ServeStale;
    const long StaleFor = 43200;
    readonly ConcurrentDictionary<string, Entry> entries = new();
    long bytes;
    public long Hits, Misses;

    sealed record Entry(byte[] Answer, long Stored, uint Ttl, int[] TtlAt);

    public int Count => entries.Count;

    static string Key(string name, ReadOnlySpan<byte> query, int questionEnd)
    {
        var (hasOpt, dnssec) = DnsPacket.Edns(query, questionEnd);
        bool cd = (query[3] & 0x10) != 0;   // "checking disabled": a different answer for a validating client
        return $"{name}|{BinaryPrimitives.ReadUInt32BigEndian(query[(questionEnd - 4)..])}|{(hasOpt ? 1 : 0)}{(dnssec ? 1 : 0)}{(cd ? 1 : 0)}";
    }

    /// <summary>The kept answer to this query, with its ID and TTLs made right, or null (none, expired, or bigger than maxSize).</summary>
    public byte[]? Get(byte[] query, string name, int questionEnd, int maxSize) => Get(query, name, questionEnd, maxSize, out _, staleToo: false);

    /// <summary>The same, and with <see cref="ServeStale"/> an answer past its time too, said to be stale (its TTLs then say 10 seconds).</summary>
    public byte[]? Get(byte[] query, string name, int questionEnd, int maxSize, out bool stale) => Get(query, name, questionEnd, maxSize, out stale, staleToo: ServeStale);

    byte[]? Get(byte[] query, string name, int questionEnd, int maxSize, out bool stale, bool staleToo)
    {
        stale = false;
        string key = Key(name, query, questionEnd);
        if (!entries.TryGetValue(key, out var e)) { Interlocked.Increment(ref Misses); return null; }
        long age = (Environment.TickCount64 - e.Stored) / 1000;
        if (age >= e.Ttl)
        {
            if (!staleToo || age >= e.Ttl + StaleFor || (e.Answer[3] & 0x0F) == 3)   // a late "no such name" may be a name that is there by now
            {
                // kept for the stale window even when this asker doesn't take stale answers: another may
                if (age >= e.Ttl + (ServeStale ? StaleFor : 0) && entries.TryRemove(new(key, e))) Interlocked.Add(ref bytes, -e.Answer.Length);
                Interlocked.Increment(ref Misses);
                return null;
            }
            stale = true;
        }
        if (e.Answer.Length > maxSize) return null;
        Interlocked.Increment(ref Hits);
        var r = (byte[])e.Answer.Clone();
        r[0] = query[0]; r[1] = query[1];                       // this query's ID
        r[2] = (byte)((r[2] & 0xFE) | (query[2] & 0x01));        // and its "recursion desired"
        query.AsSpan(12, questionEnd - 12).CopyTo(r.AsSpan(12)); // its question, letters as it asked them
        foreach (int at in e.TtlAt)
            BinaryPrimitives.WriteUInt32BigEndian(r.AsSpan(at), (uint)Math.Max(stale ? 10 : 0, BinaryPrimitives.ReadUInt32BigEndian(r.AsSpan(at)) - age));
        return r;
    }

    /// <summary>Keeps the upstream's answer to this query, when it is one to keep.</summary>
    public void Put(byte[] query, string name, int questionEnd, byte[] answer)
    {
        int rcode = answer.Length >= 12 ? answer[3] & 0x0F : -1;
        if (rcode is not (0 or 3) || (answer[2] & 0x02) != 0 || answer.Length < questionEnd) return;   // an error, or truncated
        // Its question must be the one asked: an answer to something else is never kept for this name.
        if (BinaryPrimitives.ReadUInt16BigEndian(answer.AsSpan(4)) != 1
            || !System.Text.Ascii.EqualsIgnoreCase(answer.AsSpan(12, questionEnd - 12), query.AsSpan(12, questionEnd - 12))) return;
        if (DnsPacket.Records(answer) is not { } records) return;
        uint ttl = MaxTtl;
        var at = new List<int>(records.Count);
        foreach (var r in records)
        {
            if (r.Type == 41) continue;   // the EDNS record has no TTL
            uint t = BinaryPrimitives.ReadUInt32BigEndian(answer.AsSpan(r.TtlAt));
            // "No such name" and "no records of that type" hold as long as the zone's SOA says (RFC 2308).
            if (r.Type == 6 && r.DataLength >= 20) t = Math.Min(t, BinaryPrimitives.ReadUInt32BigEndian(answer.AsSpan(r.DataAt + r.DataLength - 4)));
            if (rcode == 3 && t > MaxNoSuchName)   // written in the answer too, so Windows and the browsers ask again as soon
                BinaryPrimitives.WriteUInt32BigEndian(answer.AsSpan(r.TtlAt), t = MaxNoSuchName);
            ttl = Math.Min(ttl, t);
            at.Add(r.TtlAt);
        }
        if (at.Count == 0 || ttl == 0) return;
        string key = Key(name, query, questionEnd);
        var e = new Entry(answer, Environment.TickCount64, ttl, [.. at]);
        if (entries.TryRemove(key, out var old)) Interlocked.Add(ref bytes, -old.Answer.Length);
        if (entries.TryAdd(key, e) && Interlocked.Add(ref bytes, answer.Length) > MaxBytes) Trim();
    }

    // ponytail: full means the expired ones go, then everything if that wasn't enough; an LRU if hit rates show the need
    void Trim()
    {
        long now = Environment.TickCount64;
        foreach (var (key, e) in entries)
            if ((now - e.Stored) / 1000 >= e.Ttl + (ServeStale ? StaleFor : 0) && entries.TryRemove(new(key, e))) Interlocked.Add(ref bytes, -e.Answer.Length);
        if (Interlocked.Read(ref bytes) > MaxBytes) Clear();
    }

    /// <summary>Everything forgotten: a new upstream may answer differently.</summary>
    public void Clear()
    {
        entries.Clear();
        Interlocked.Exchange(ref bytes, 0);
    }
}
