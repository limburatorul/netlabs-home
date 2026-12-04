using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace NetLabs;

/// <summary>
/// DNS blocking rules in the formats AdGuard Home reads, built once and then only read (the DNS server swaps in a new
/// set when lists change, so lookups never take a lock).
///
///   ||example.com^         example.com and every subdomain          @@||example.com^   never block these (wins)
///   |example.com^          example.com only                          0.0.0.0 example.com   hosts file: that name only
///   example.com            that name only (domains-only lists)       ||ad*.example.com^, *ads*, /regex/   patterns
///   ! comment   # comment
///
///   ||example.com^$important     blocks even where a plain @@ rule allows; @@||example.com^$important wins over all
///
/// Rules with other $modifiers ($client, $dnsrewrite, $badfilter…) are skipped rather than half-applied, and counted.
/// </summary>
public sealed class Rules
{
    // name → the list that holds the rule, so the query log can say who blocked it
    readonly NameSet blockExact = new(), blockTree = new(), allowExact = new(), allowTree = new();
    // the same four for rules marked $important, which decide before the plain ones
    readonly NameSet blockExactNow = new(), blockTreeNow = new(), allowExactNow = new(), allowTreeNow = new();
    // the lists' names, each kept once; a NameSet says which by its place here
    readonly List<string> lists = [];
    readonly Dictionary<string, ushort> listIndex = [];
    // patterns by kind (block, allow; each plain and $important): a /regex/ rule as a regex, a rule with wildcards as
    // its parts between the stars (a regex each took 20 KB, and a list's few hundred of them 9 MB)
    readonly List<(Regex? Re, Glob? Glob, string List)>[] patterns = [[], [], [], []];
    static int Kind(bool allow, bool important) => (allow ? 1 : 0) + (important ? 2 : 0);
    static readonly TimeSpan RegexBudget = TimeSpan.FromMilliseconds(20);

    public int Count { get; private set; }
    public int Skipped { get; private set; }
    int seen;   // rules read, those an earlier list already had included

    /// <summary>
    /// Adds every rule in a list's text. Returns how many rules the list has, and how many of them are new: a rule an
    /// earlier list already has stays that list's (the query log names the first list that blocks a name).
    /// </summary>
    public (int Rules, int New) Add(string text, string list) => Add(new StringReader(text), list);

    /// <summary>
    /// The same, a line at a time from a list's file as it is read: never its whole text in memory, which is twice the
    /// file's size (28 MB for a 14 MB list), at the peak of a rebuild.
    /// </summary>
    public (int Rules, int New) Add(TextReader text, string list)
    {
        int before = Count, seenBefore = seen;
        for (string? line; (line = text.ReadLine()) is not null;) AddLine(line.Trim(), list);
        foreach (var set in Sets) set.Trim();
        return (seen - seenBefore, Count - before);
    }

    NameSet[] Sets => [blockExact, blockTree, allowExact, allowTree, blockExactNow, blockTreeNow, allowExactNow, allowTreeNow];

    /// <summary>
    /// Called once every list is in, before the rules are used: the names are packed to about a third of the room
    /// (13 bytes a rule, from 34), each lookup a little slower. Rules added after it are taken as before (the names
    /// are unpacked for it).
    /// </summary>
    public void Freeze()
    {
        foreach (var set in Sets) set.Freeze();
    }

    void AddLine(string line, string list)
    {
        if (line.Length == 0 || line[0] is '!' or '#' or '[') return;   // comments, and "[Adblock Plus 2.0]" headers
        // rules for browsers, not for DNS: what is hidden in pages, and scriptlets (#%#)
        if (line.Contains("##") || line.Contains("#@#") || line.Contains("#?#") || line.Contains("#$#") || line.Contains("#%#")) { Skipped++; return; }

        bool allow = line.StartsWith("@@", StringComparison.Ordinal);
        if (allow) line = line[2..];
        // $important alone is read; with any other modifier beside it the rule is skipped below, like the rest
        bool important = line.EndsWith("$important", StringComparison.OrdinalIgnoreCase);
        if (important) line = line[..^"$important".Length];

        // /regex/ — before looking for $, which a regex may end with
        if (line.Length > 2 && line[0] == '/' && line.LastIndexOf('/') is var end and > 0)
        {
            if (end != line.Length - 1) { Skipped++; return; }   // a regex with modifiers
            try { patterns[Kind(allow, important)].Add((new Regex(line[1..end], RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, RegexBudget), null, list)); Count++; seen++; }
            catch (ArgumentException) { Skipped++; }
            return;
        }
        if (line.Contains('$')) { Skipped++; return; }

        // hosts file: "0.0.0.0 a.com b.com  # comment"
        string[] parts = line.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > 1 && IPAddress.TryParse(parts[0], out var ip))
        {
            // Anything else than a sink address is a rewrite to that address, which this filter doesn't do.
            if (!(ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || IPAddress.IsLoopback(ip))) { Skipped++; return; }
            foreach (string host in parts.Skip(1).TakeWhile(p => p[0] != '#'))
                // "127.0.0.1 localhost" and friends: names without a dot are the machine itself, never block them.
                if (host.Contains('.') && IsDomain(host)) Put(Set(allow, tree: false, important), host, list);
            return;
        }
        if (parts.Length != 1) { Skipped++; return; }

        bool tree = line.StartsWith("||", StringComparison.Ordinal), anchored = !tree && line.StartsWith('|');
        string body = tree ? line[2..] : anchored ? line[1..] : line;
        bool endsAtName = body.EndsWith('^') || body.EndsWith('|');
        if (endsAtName) body = body[..^1].TrimEnd('^');

        if (IsDomain(body) && (tree || anchored || !line.EndsWith('^')))
        {
            // ||a.com and ||a.com^ cover the subdomains; |a.com^ and a bare a.com are that name only
            Put(Set(allow, tree, important), body, list);
            return;
        }
        if (body.Length == 0 || body.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or '*'))) { Skipped++; return; }

        // A pattern: * is anything; || starts at a label, | at the name's start; ^ or | at the end ends the name.
        patterns[Kind(allow, important)].Add((null, new Glob(body, atLabel: tree, atStart: anchored, atEnd: endsAtName), list));
        Count++;
        seen++;
    }

    NameSet Set(bool allow, bool tree, bool important) =>
        important ? (tree ? (allow ? allowTreeNow : blockTreeNow) : (allow ? allowExactNow : blockExactNow))
                  : (tree ? (allow ? allowTree : blockTree) : (allow ? allowExact : blockExact));

    void Put(NameSet set, string host, string list)
    {
        if (!listIndex.TryGetValue(list, out ushort index))
        {
            index = (ushort)lists.Count;
            lists.Add(list);
            listIndex[list] = index;
        }
        string key = host.ToLowerInvariant();
        if (set.TryAdd(key, index)) { Count++; seen++; }
        else if (set.TryGet(key.AsSpan(), out ushort had) && had != index) seen++;   // an earlier list's rule this one has too; a repeat within one list counts once
    }

    static bool IsDomain(string s) =>
        s.Length is > 0 and <= 253 && s[0] != '.' && s[^1] != '.' && !s.Contains("..")
        && s.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_');

    /// <summary>
    /// The list that blocks this name, or null when it may be resolved. In AdGuard Home's order: an important allow,
    /// then an important block, then a plain allow, then a plain block.
    /// </summary>
    public string? Blocker(string name)
    {
        name = name.TrimEnd('.').ToLowerInvariant();
        if (Find(name, allowExactNow, allowTreeNow) is not null || Pattern(name, allow: true, important: true) is not null) return null;
        if ((Find(name, blockExactNow, blockTreeNow) ?? Pattern(name, allow: false, important: true)) is { } now) return now;
        if (Find(name, allowExact, allowTree) is not null || Pattern(name, allow: true, important: false) is not null) return null;
        return Find(name, blockExact, blockTree) ?? Pattern(name, allow: false, important: false);
    }

    /// <summary>An allow rule (@@) names this one: what Net Labs Home's category blocks give way to.</summary>
    public bool Allows(string name)
    {
        name = name.TrimEnd('.').ToLowerInvariant();
        return Find(name, allowExactNow, allowTreeNow) is not null || Find(name, allowExact, allowTree) is not null
            || Pattern(name, allow: true, important: true) is not null || Pattern(name, allow: true, important: false) is not null;
    }

    /// <summary>
    /// For the browser extension: what blocks the name now, and whether an allow rule (@@||name^) lets it through. Not
    /// blocked by the rules nor allowed by one, the newest answer for it says (<paramref name="lastBlockedBy"/>, from
    /// the query log): an alias the answer pointed at, Net Labs Home's look, which such a rule doesn't change.
    /// </summary>
    public (string? By, bool CanAllow) Why(string name, string? lastBlockedBy) =>
        Blocker(name) is { } list ? (list, true) : Allows(name) ? (null, false) : (lastBlockedBy, false);

    string? Find(string name, NameSet exact, NameSet tree)
    {
        if (exact.TryGet(name.AsSpan(), out ushort list)) return lists[list];
        // the name, then each name it is under (a.b.example.com, b.example.com, example.com, com): no copies made
        for (var s = name.AsSpan(); ; )
        {
            if (tree.TryGet(s, out list)) return lists[list];
            int dot = s.IndexOf('.');
            if (dot < 0) return null;
            s = s.Slice(dot + 1);
        }
    }

    string? Pattern(string name, bool allow, bool important)
    {
        foreach (var (re, glob, list) in patterns[Kind(allow, important)])
        {
            if (glob is not null) { if (glob.Matches(name)) return list; continue; }
            try { if (re!.IsMatch(name)) return list; }
            catch (RegexMatchTimeoutException) { }   // a list's regex that runs away matches nothing
        }
        return null;
    }
}

/// <summary>
/// A rule with wildcards (||ad*.example.com^, *ads*): its parts between the stars, looked for in a name one after
/// another, letters' case aside. What the regex "(?:^|\.)ad.*\.example\.com$" did for it, in a few bytes.
/// </summary>
sealed class Glob(string body, bool atLabel, bool atStart, bool atEnd)
{
    readonly string[] parts = body.Split('*');
    const StringComparison Same = StringComparison.OrdinalIgnoreCase;

    public bool Matches(string name)
    {
        string first = parts[0], last = parts[^1];
        if (parts.Length == 1)
        {
            if (!atEnd) return Start(name) >= 0;
            // the whole of it at the name's end, where it has to start by the rule's start too
            int from = name.Length - first.Length;
            return from >= 0 && name.EndsWith(first, Same) && (atStart ? from == 0 : !atLabel || from == 0 || name[from - 1] == '.');
        }
        // The first part at the earliest place it may be: any later place leaves the other parts less room.
        int at = Start(name);
        if (at < 0) return false;
        at += first.Length;
        for (int i = 1; i < parts.Length - 1; i++)
        {
            int found = name.IndexOf(parts[i], at, Same);
            if (found < 0) return false;
            at = found + parts[i].Length;
        }
        return atEnd ? name.Length - last.Length >= at && name.EndsWith(last, Same) : name.IndexOf(last, at, Same) >= 0;
    }

    /// <summary>Where the first part is, at the earliest: at the name's start, at a label's start, or anywhere, as the rule says; -1 when nowhere.</summary>
    int Start(string name)
    {
        string first = parts[0];
        if (atStart) return name.StartsWith(first, Same) ? 0 : -1;
        for (int at = 0; ; at++)
        {
            at = name.IndexOf(first, at, Same);
            if (at < 0 || !atLabel || at == 0 || name[at - 1] == '.') return at;
        }
    }
}

/// <summary>
/// Names (lower-case ASCII, as rules hold them), each with a small number, kept compactly. While the rules are built:
/// the names' letters one byte each in one array, an open-addressing table of where each starts (about a third of a
/// Dictionary of strings' memory). Once built (<see cref="Freeze"/>): the names sorted by their letters from the end,
/// so that the names of one domain and of one ending sit together, each kept as how many letters it shares with the
/// one before it and the rest; a third of the room again, and still every name exactly.
/// </summary>
sealed class NameSet
{
    // Packed (after Freeze): blocks of 32 names, each name backwards. A block's first name whole: its length, its
    // value, its letters; the others: the letters shared with the name before, the number of the rest, the value,
    // the rest. The value takes one byte, or two when some value is over 255.
    const int Block = 32;
    byte[]? packed;
    int[] blocks = [];   // where each block starts in packed
    bool wide;

    // Every name is one run of bytes here: its length, its value (two bytes), its letters.
    byte[] letters = new byte[256];
    int used;
    int count;
    int[] slots = new int[32];   // where a name's run starts, + 1; 0 is empty

    static uint Hash(ReadOnlySpan<char> name)
    {
        uint h = 2166136261;
        foreach (char c in name) h = (h ^ c) * 16777619;
        return h;
    }

    static uint Hash(ReadOnlySpan<byte> name)
    {
        uint h = 2166136261;
        foreach (byte c in name) h = (h ^ c) * 16777619;
        return h;
    }

    bool Same(int run, ReadOnlySpan<char> name)
    {
        if (letters[run] != name.Length) return false;
        for (int i = 0; i < name.Length; i++) if (letters[run + 3 + i] != name[i]) return false;
        return true;
    }

    int Slot(ReadOnlySpan<char> name)
    {
        int mask = slots.Length - 1;
        for (int i = (int)(Hash(name) & (uint)mask); ; i = (i + 1) & mask)
            if (slots[i] == 0 || Same(slots[i] - 1, name)) return i;
    }

    public bool TryGet(ReadOnlySpan<char> name, out ushort value)
    {
        value = 0;
        if (count == 0 || name.Length > 255) return false;
        if (packed is not null) return Find(name, out value);
        int slot = slots[Slot(name)];
        if (slot == 0) return false;
        value = (ushort)(letters[slot] | letters[slot + 1] << 8);   // the two bytes after the length
        return true;
    }

    /// <summary>Adds the name (ASCII, at most 255 letters) with its value; false when it is there already.</summary>
    public bool TryAdd(string name, ushort value)
    {
        if (name.Length > 255) return false;
        if (packed is not null) Thaw();
        if ((count + 1) * 4 > slots.Length * 3) Grow();
        int slot = Slot(name.AsSpan());
        if (slots[slot] != 0) return false;
        int end = used + 3 + name.Length;
        // doubled while small, then a quarter more at a time: the copy from 16 MB to 32 was the peak of a rebuild
        if (end > letters.Length) Array.Resize(ref letters, Math.Max(letters.Length < 1 << 20 ? letters.Length * 2 : letters.Length + (letters.Length >> 2), end));
        letters[used] = (byte)name.Length;
        letters[used + 1] = (byte)value;
        letters[used + 2] = (byte)(value >> 8);
        for (int i = 0; i < name.Length; i++) letters[used + 3 + i] = (byte)name[i];
        slots[slot] = used + 1;
        used = end;
        count++;
        return true;
    }

    void Grow()
    {
        slots = new int[slots.Length * 2];
        int mask = slots.Length - 1;
        for (int run = 0; run < used; run += 3 + letters[run])
        {
            int i = (int)(Hash(letters.AsSpan(run + 3, letters[run])) & (uint)mask);
            while (slots[i] != 0) i = (i + 1) & mask;
            slots[i] = run + 1;
        }
    }

    /// <summary>The letters cut to what they hold, once a list is in: the doubling's spare room given back.</summary>
    public void Trim()
    {
        if (packed is null && letters.Length > used) Array.Resize(ref letters, Math.Max(used, 1));
    }

    /// <summary>Two names of the building form by their letters from the end; of two that share them all, the shorter first.</summary>
    static int CompareBackwards(byte[] letters, int a, int b)
    {
        int la = letters[a], lb = letters[b];
        for (int i = 1, n = Math.Min(la, lb); i <= n; i++)
        {
            int d = letters[a + 2 + la - i + 1] - letters[b + 2 + lb - i + 1];
            if (d != 0) return d;
        }
        return la - lb;
    }

    /// <summary>The names packed (see the class); the building form is let go.</summary>
    public void Freeze()
    {
        if (packed is not null || count == 0) return;
        var runs = new int[count];
        for (int run = 0, i = 0; run < used; run += 3 + letters[run]) runs[i++] = run;
        byte[] from = letters;
        Array.Sort(runs, (a, b) => CompareBackwards(from, a, b));
        wide = false;
        foreach (int run in runs) if (from[run + 2] != 0) { wide = true; break; }
        int valueBytes = wide ? 2 : 1;

        // the letters two names share from the end, counted once for the size and once for the writing
        int Shared(int i)
        {
            int a = runs[i - 1], b = runs[i], la = from[a], lb = from[b], n = 0;
            while (n < la && n < lb && from[a + 2 + la - n] == from[b + 2 + lb - n]) n++;
            return n;
        }
        long size = 0;
        for (int i = 0; i < count; i++)
            size += i % Block == 0 ? 1 + valueBytes + from[runs[i]] : 2 + valueBytes + from[runs[i]] - Shared(i);
        var to = new byte[size];
        var starts = new int[(count + Block - 1) / Block];
        int at = 0;
        for (int i = 0; i < count; i++)
        {
            int run = runs[i], length = from[run], shared = 0;
            if (i % Block == 0) starts[i / Block] = at;
            else { shared = Shared(i); to[at++] = (byte)shared; }
            to[at++] = (byte)(length - shared);
            to[at++] = from[run + 1];
            if (wide) to[at++] = from[run + 2];
            for (int k = shared; k < length; k++) to[at++] = from[run + 2 + length - k];   // backwards, from where the shared part ends
        }
        (packed, blocks) = (to, starts);
        (letters, slots, used) = ([], [], 0);
    }

    /// <summary>A packed name looked up: the block it would be in by halving, then that block's names one after another.</summary>
    bool Find(ReadOnlySpan<char> name, out ushort value)
    {
        value = 0;
        Span<byte> key = stackalloc byte[name.Length];
        for (int i = 0; i < name.Length; i++)
        {
            char c = name[name.Length - 1 - i];
            if (c > 127) return false;   // no rule holds such a letter; as a byte it would pass for another
            key[i] = (byte)c;
        }
        byte[] p = packed!;
        int valueBytes = wide ? 2 : 1;
        // the last block whose first name is at or before the key
        int low = 0, high = blocks.Length - 1;
        while (low < high)
        {
            int middle = (low + high + 1) / 2, first = blocks[middle];
            if (p.AsSpan(first + 1 + valueBytes, p[first]).SequenceCompareTo(key) <= 0) low = middle; else high = middle - 1;
        }
        // That block's names in turn, none of them put together: only how far each agrees with the key is kept.
        // A name that shares more letters with the one before than the key did differs from the key where that one
        // did, so it is before the key too; one that shares fewer is after it, and so is every name behind it.
        int at = blocks[low], names = Math.Min(Block, count - low * Block), agreed = 0;
        for (int i = 0; i < names; i++)
        {
            int shared = i == 0 ? 0 : p[at++], rest = p[at++];
            int v = p[at++];
            if (wide) v |= p[at++] << 8;
            int tail = at;
            at += rest;
            if (shared > agreed) continue;
            if (shared < agreed) return false;
            int same = 0;
            while (same < rest && agreed + same < key.Length && p[tail + same] == key[agreed + same]) same++;
            agreed += same;
            if (same == rest)
            {
                if (agreed == key.Length) { value = (ushort)v; return true; }
                continue;   // the key goes on after this name: the name is before it
            }
            if (agreed == key.Length || p[tail + same] > key[agreed]) return false;   // sorted: the key would have come before this one
        }
        return false;
    }

    /// <summary>Back to the building form, for a rule added after Freeze.</summary>
    void Thaw()
    {
        byte[] p = packed!;
        int names = count, valueBytes = wide ? 2 : 1, at = 0;
        (packed, blocks, count, used) = (null, [], 0, 0);
        (letters, slots) = (new byte[256], new int[32]);
        Span<byte> current = stackalloc byte[255];
        Span<char> name = stackalloc char[255];
        for (int i = 0; i < names; i++)
        {
            int shared = i % Block == 0 ? 0 : p[at++], rest = p[at++];
            int v = p[at++];
            if (valueBytes == 2) v |= p[at++] << 8;
            p.AsSpan(at, rest).CopyTo(current[shared..]);
            at += rest;
            int length = shared + rest;
            for (int k = 0; k < length; k++) name[k] = (char)current[length - 1 - k];
            TryAdd(name[..length].ToString(), (ushort)v);
        }
    }
}

/// <summary>The bits of a DNS message the filter needs: the question, and an answer that sends a blocked name nowhere.</summary>
public static class DnsPacket
{
    public const ushort A = 1, AAAA = 28, Ptr = 12;

    /// <summary>Reads the one question of a query. False for anything that isn't a plain one-question query.</summary>
    public static bool TryReadQuestion(ReadOnlySpan<byte> m, out string name, out ushort type, out int end)
    {
        name = ""; type = 0; end = 0;
        if (m.Length < 12 || (m[2] & 0x80) != 0 || BinaryPrimitives.ReadUInt16BigEndian(m[4..]) != 1) return false;
        var sb = new StringBuilder();
        int at = 12;
        while (true)
        {
            if (at >= m.Length) return false;
            int len = m[at++];
            if (len == 0) break;
            if (len > 63 || at + len > m.Length || sb.Length + len > 253) return false;   // also refuses compression pointers
            if (sb.Length > 0) sb.Append('.');
            foreach (byte b in m.Slice(at, len)) sb.Append((char)b);
            at += len;
        }
        if (at + 4 > m.Length) return false;
        type = BinaryPrimitives.ReadUInt16BigEndian(m[at..]);
        end = at + 4;
        name = sb.ToString();
        return true;
    }

    /// <summary>
    /// The answer for a blocked name, the way AdGuard Home gives it: 0.0.0.0 for A, :: for AAAA, an empty answer for
    /// other types, a 10-second TTL so an unblocked name comes back quickly.
    /// </summary>
    public static byte[] Blocked(ReadOnlySpan<byte> query, int questionEnd, ushort type) =>
        WithAddresses(query, questionEnd, type, [IPAddress.Any, IPAddress.IPv6Any], 10);

    /// <summary>
    /// An answer with the addresses given that fit the type asked (IPv4 for A, IPv6 for AAAA); none, with no error, for
    /// another type or when none fits: the name exists, without records of that kind.
    /// </summary>
    public static byte[] WithAddresses(ReadOnlySpan<byte> query, int questionEnd, ushort type, IReadOnlyList<IPAddress> addresses, uint ttl)
    {
        var family = type switch { A => AddressFamily.InterNetwork, AAAA => AddressFamily.InterNetworkV6, _ => (AddressFamily?)null };
        var fit = addresses.Where(a => a.AddressFamily == family).ToList();
        int size = type == A ? 4 : 16;
        int opt = OptOf(query, questionEnd);
        var r = new byte[questionEnd + fit.Count * (12 + size) + (opt >= 0 ? OptSize : 0)];
        query[..questionEnd].CopyTo(r);
        r[2] = (byte)(0x80 | (query[2] & 0x79));   // response; keep the opcode and "recursion desired"
        r[3] = 0x80;                                 // recursion available, no error
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(6), (ushort)fit.Count);
        r.AsSpan(8, 4).Clear();                      // no authority, no additional (yet)
        for (int i = 0; i < fit.Count; i++)
        {
            var a = r.AsSpan(questionEnd + i * (12 + size));
            BinaryPrimitives.WriteUInt16BigEndian(a, 0xC00C);   // the name: a pointer to the question's
            BinaryPrimitives.WriteUInt16BigEndian(a[2..], type);
            BinaryPrimitives.WriteUInt16BigEndian(a[4..], 1);    // class IN
            BinaryPrimitives.WriteUInt32BigEndian(a[6..], ttl);
            BinaryPrimitives.WriteUInt16BigEndian(a[10..], (ushort)size);
            fit[i].TryWriteBytes(a[12..], out _);
        }
        if (opt >= 0) WriteOpt(query, opt, r);
        return r;
    }

    /// <summary>
    /// An answer of the header (and the question, when there is one) with an error: FormErr 1, ServFail 2, NotImp 4,
    /// Refused 5. questionEnd is 12 when there is no question to give back.
    /// </summary>
    public static byte[] Error(ReadOnlySpan<byte> query, int questionEnd, byte rcode)
    {
        int opt = questionEnd > 12 ? OptOf(query, questionEnd) : -1;
        var r = new byte[questionEnd + (opt >= 0 ? OptSize : 0)];
        query[..questionEnd].CopyTo(r);
        r[2] = (byte)(0x80 | (query[2] & 0x79));
        r[3] = (byte)(0x80 | rcode);
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(4), (ushort)(questionEnd > 12 ? 1 : 0));
        r.AsSpan(6, 6).Clear();
        if (opt >= 0) WriteOpt(query, opt, r);
        return r;
    }

    public const byte FormErr = 1, ServFail = 2, NxDomain = 3, NotImp = 4, Refused = 5;
    const int OptSize = 11;

    /// <summary>
    /// An empty answer with the "truncated" bit: what a server gives over UDP when the answer is bigger than the client
    /// takes, so it asks again over TCP.
    /// </summary>
    public static byte[] Truncated(ReadOnlySpan<byte> query, int questionEnd)
    {
        var r = Error(query, questionEnd, 0);
        r[2] |= 0x02;
        return r;
    }

    /// <summary>The biggest UDP answer the client takes: what its EDNS record says (512 at least), else 512.</summary>
    public static int UdpSize(ReadOnlySpan<byte> query, int questionEnd) =>
        OptOf(query, questionEnd) is int opt and >= 0 ? Math.Max(512, (int)BinaryPrimitives.ReadUInt16BigEndian(query[(opt + 3)..])) : 512;

    /// <summary>The DNSSEC OK bit of the query's EDNS record, and whether it has one at all.</summary>
    public static (bool HasOpt, bool Dnssec) Edns(ReadOnlySpan<byte> query, int questionEnd) =>
        OptOf(query, questionEnd) is int opt and >= 0 ? (true, (query[opt + 7] & 0x80) != 0) : (false, false);

    /// <summary>A query for one name, with "recursion desired" and a random ID (Net Labs Home asks for its upstream's address).</summary>
    public static byte[] Query(string name, ushort type)
    {
        var n = Name(name);
        var q = new byte[12 + n.Length + 4];
        RandomNumberGenerator.Fill(q.AsSpan(0, 2));
        q[2] = 0x01;   // recursion desired
        q[5] = 1;      // one question
        n.CopyTo(q, 12);
        BinaryPrimitives.WriteUInt16BigEndian(q.AsSpan(12 + n.Length), type);
        BinaryPrimitives.WriteUInt16BigEndian(q.AsSpan(14 + n.Length), 1);   // class IN
        return q;
    }

    /// <summary>A name as DNS writes it: each label after its length, then a 0.</summary>
    static byte[] Name(string name)
    {
        var labels = name.TrimEnd('.').Split('.');
        var b = new byte[labels.Sum(l => l.Length + 1) + 1];
        int at = 0;
        foreach (var l in labels)
        {
            if (l.Length is 0 or > 63) throw new FormatException($"{name} isn't a name.");
            b[at++] = (byte)l.Length;
            foreach (char c in l) b[at++] = (byte)c;
        }
        return b;
    }

    /// <summary>
    /// The answer for an alias (a CNAME among Net Labs Home's local records): the CNAME to the target, then the target's
    /// addresses taken from its own answer, under the target's name; its "no such name" kept. Records of other types
    /// aren't copied (their data can hold compressed names): the CNAME alone answers them.
    /// </summary>
    public static byte[] WithAlias(ReadOnlySpan<byte> query, int questionEnd, string target, ReadOnlySpan<byte> targetAnswer, uint ttl)
    {
        var copied = (Records(targetAnswer) ?? []).Where(r => r.Section == 0 && r.Type is A or AAAA).ToList();
        var name = Name(target);
        int opt = OptOf(query, questionEnd);
        var m = new byte[questionEnd + 12 + name.Length + copied.Sum(r => 12 + r.DataLength) + (opt >= 0 ? OptSize : 0)];
        query[..questionEnd].CopyTo(m);
        m[2] = (byte)(0x80 | (query[2] & 0x79));
        m[3] = (byte)(0x80 | ((targetAnswer[3] & 0x0F) == NxDomain ? NxDomain : 0));
        BinaryPrimitives.WriteUInt16BigEndian(m.AsSpan(6), (ushort)(1 + copied.Count));
        m.AsSpan(8, 4).Clear();
        int at = questionEnd;
        WriteRecord(m, ref at, 0xC00C, 5, ttl, name);                    // the question's name, CNAME, the target
        ushort targetAt = (ushort)(0xC000 | (questionEnd + 12));           // a pointer to the target just written
        foreach (var r in copied)
            WriteRecord(m, ref at, targetAt, r.Type, BinaryPrimitives.ReadUInt32BigEndian(targetAnswer[r.TtlAt..]), targetAnswer.Slice(r.DataAt, r.DataLength));
        if (opt >= 0) WriteOpt(query, opt, m);
        return m;
    }

    static void WriteRecord(byte[] m, ref int at, ushort namePointer, ushort type, uint ttl, ReadOnlySpan<byte> data)
    {
        var r = m.AsSpan(at);
        BinaryPrimitives.WriteUInt16BigEndian(r, namePointer);
        BinaryPrimitives.WriteUInt16BigEndian(r[2..], type);
        BinaryPrimitives.WriteUInt16BigEndian(r[4..], 1);   // class IN
        BinaryPrimitives.WriteUInt32BigEndian(r[6..], ttl);
        BinaryPrimitives.WriteUInt16BigEndian(r[10..], (ushort)data.Length);
        data.CopyTo(r[12..]);
        at += 12 + data.Length;
    }

    /// <param name="Section">0 answer, 1 authority, 2 additional.</param>
    public readonly record struct Record(ushort Type, int TtlAt, int DataAt, int DataLength, int Section);

    /// <summary>
    /// The names an answer says the name asked is an alias of (its CNAME records' targets), in lower case: what a
    /// tracker hides behind when it is given a name under the site's own.
    /// </summary>
    public static List<string> AliasTargets(ReadOnlySpan<byte> m)
    {
        var found = new List<string>();
        if (Records(m) is not { } records) return found;
        foreach (var r in records)
            if (r.Section == 0 && r.Type == 5 && ReadName(m, r.DataAt) is { Length: > 0 } target) found.Add(target.ToLowerInvariant());
        return found;
    }

    /// <summary>The names a PTR answer gives (the Devices page's names from the router).</summary>
    public static List<string> PtrTargets(ReadOnlySpan<byte> m)
    {
        var found = new List<string>();
        if (Records(m) is not { } records) return found;
        foreach (var r in records)
            if (r.Section == 0 && r.Type == Ptr && ReadName(m, r.DataAt) is { Length: > 0 } target) found.Add(target);
        return found;
    }

    /// <summary>The addresses an answer gives (its A and AAAA records).</summary>
    public static List<IPAddress> Addresses(ReadOnlySpan<byte> m)
    {
        var found = new List<IPAddress>();
        if (Records(m) is not { } records) return found;
        foreach (var r in records)
            if (r.Section == 0 && ((r.Type == A && r.DataLength == 4) || (r.Type == AAAA && r.DataLength == 16)))
                found.Add(new IPAddress(m.Slice(r.DataAt, r.DataLength).ToArray()));
        return found;
    }

    /// <summary>A name inside a message, its pointers followed (ten at most); null when it doesn't read.</summary>
    static string? ReadName(ReadOnlySpan<byte> m, int at)
    {
        var sb = new StringBuilder();
        for (int jumps = 0; at < m.Length;)
        {
            int len = m[at];
            if (len == 0) return sb.ToString();
            if ((len & 0xC0) == 0xC0)
            {
                if (at + 1 >= m.Length || ++jumps > 10) return null;
                at = ((len & 0x3F) << 8) | m[at + 1];
                continue;
            }
            if (len > 63 || at + 1 + len > m.Length || sb.Length + len > 253) return null;
            if (sb.Length > 0) sb.Append('.');
            foreach (byte b in m.Slice(at + 1, len)) sb.Append((char)b);
            at += 1 + len;
        }
        return null;
    }

    /// <summary>Every record of a message after its questions, or null when it is malformed.</summary>
    public static List<Record>? Records(ReadOnlySpan<byte> m)
    {
        if (m.Length < 12) return null;
        int questions = BinaryPrimitives.ReadUInt16BigEndian(m[4..]), at = 12;
        int[] counts = [BinaryPrimitives.ReadUInt16BigEndian(m[6..]), BinaryPrimitives.ReadUInt16BigEndian(m[8..]), BinaryPrimitives.ReadUInt16BigEndian(m[10..])];
        for (int i = 0; i < questions; i++)
        {
            if (!SkipName(m, ref at) || at + 4 > m.Length) return null;
            at += 4;
        }
        var records = new List<Record>(counts.Sum());
        for (int section = 0; section < 3; section++)
            for (int i = 0; i < counts[section]; i++)
            {
                if (!SkipName(m, ref at) || at + 10 > m.Length) return null;
                int length = BinaryPrimitives.ReadUInt16BigEndian(m[(at + 8)..]);
                if (at + 10 + length > m.Length) return null;
                records.Add(new(BinaryPrimitives.ReadUInt16BigEndian(m[at..]), at + 4, at + 10, length, section));
                at += 10 + length;
            }
        return records;
    }

    static bool SkipName(ReadOnlySpan<byte> m, ref int at)
    {
        while (at < m.Length)
        {
            int len = m[at];
            if (len == 0) { at++; return true; }
            if ((len & 0xC0) == 0xC0) { at += 2; return at <= m.Length; }   // a pointer ends the name
            if (len > 63) return false;
            at += 1 + len;
        }
        return false;
    }

    /// <summary>Where the query's EDNS record (OPT) starts, right after its question, or -1 when it has none.</summary>
    static int OptOf(ReadOnlySpan<byte> query, int questionEnd)
    {
        if (query.Length < questionEnd + OptSize || BinaryPrimitives.ReadUInt16BigEndian(query[10..]) == 0) return -1;
        if (BinaryPrimitives.ReadUInt16BigEndian(query[6..]) != 0 || BinaryPrimitives.ReadUInt16BigEndian(query[8..]) != 0) return -1;
        return query[questionEnd] == 0 && BinaryPrimitives.ReadUInt16BigEndian(query[(questionEnd + 1)..]) == 41 ? questionEnd : -1;
    }

    /// <summary>
    /// An OPT record at the end of the answer, as RFC 6891 asks of a server that got one: 1232-byte UDP size, version 0,
    /// the query's DNSSEC OK bit, no options. Counted as the answer's one additional record.
    /// </summary>
    static void WriteOpt(ReadOnlySpan<byte> query, int opt, byte[] r)
    {
        var o = r.AsSpan(r.Length - OptSize);
        o[0] = 0;                                                // the root name
        BinaryPrimitives.WriteUInt16BigEndian(o[1..], 41);       // OPT
        BinaryPrimitives.WriteUInt16BigEndian(o[3..], 1232);     // the UDP size this server takes
        o[5] = 0; o[6] = 0;                                      // extended RCODE, version 0
        o[7] = (byte)(query[opt + 7] & 0x80); o[8] = 0;          // DO as asked
        BinaryPrimitives.WriteUInt16BigEndian(o[9..], 0);        // no options
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(10), 1);
    }

    public static string TypeName(ushort type) => type switch
    {
        1 => "A", 28 => "AAAA", 5 => "CNAME", 15 => "MX", 16 => "TXT", 2 => "NS", 6 => "SOA", 12 => "PTR", 33 => "SRV",
        64 => "SVCB", 65 => "HTTPS", _ => type.ToString(),
    };
}
