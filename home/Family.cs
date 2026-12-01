using System.Collections;
using System.Net;
using System.Net.Mail;
using System.Text;
using System.Text.Json;

namespace NetLabsHome;

/// <summary>
/// Minutes of a day in which a profile's devices asked for a service's names, for the daily limits. A query marks its
/// minute and the four after it (a video playing asks for names only now and then), so the count is an estimate of
/// use, never a stopwatch. Kept for today only, and saved with the other numbers.
/// </summary>
public sealed class Usage
{
    public DateTime Day { get; set; }
    /// <summary>"profile|service" → the day's 1440 minutes, a bit each (base64 in the file).</summary>
    public Dictionary<string, byte[]> Used { get; set; } = [];

    const int Span = 5;
    static readonly string File_ = Path.Combine(Store.Folder, "usage.json");
    readonly Lock gate = new();

    void Today(DateTime now) { if (Day != now.Date) { Day = now.Date; Used.Clear(); } }

    public void Mark(string who, string service, DateTime now)
    {
        lock (gate)
        {
            Today(now);
            string key = who + "|" + service;
            if (!Used.TryGetValue(key, out var bits)) bits = Used[key] = new byte[180];
            int minute = now.Hour * 60 + now.Minute;
            for (int m = minute; m < Math.Min(1440, minute + Span); m++) bits[m >> 3] |= (byte)(1 << (m & 7));
        }
    }

    public int Minutes(string who, string service, DateTime now)
    {
        lock (gate)
        {
            Today(now);
            return Used.TryGetValue(who + "|" + service, out var bits) ? bits.Sum(b => System.Numerics.BitOperations.PopCount(b)) : 0;
        }
    }

    /// <summary>What a profile has used today, by service.</summary>
    public Dictionary<string, int> Of(string who, DateTime now)
    {
        lock (gate)
        {
            Today(now);
            return Used.Where(u => u.Key.StartsWith(who + "|", StringComparison.Ordinal))
                .ToDictionary(u => u.Key[(who.Length + 1)..], u => u.Value.Sum(b => System.Numerics.BitOperations.PopCount(b)));
        }
    }

    public static Usage Load()
    {
        try { if (File.Exists(File_)) return JsonSerializer.Deserialize<Usage>(File.ReadAllText(File_)) ?? new(); }
        catch (Exception x) when (x is JsonException or IOException) { }
        return new();
    }

    public void Save()
    {
        string text;
        lock (gate) text = JsonSerializer.Serialize(this);
        try { File.WriteAllText(File_ + ".new", text); File.Move(File_ + ".new", File_, overwrite: true); }
        catch (IOException x) { Console.WriteLine("Usage: " + x.Message); }
    }
}

/// <summary>Where Net Labs Home sends word: a web address it posts to (ntfy, a chat's webhook), and email through your own mail server.</summary>
public sealed class NotifySettings
{
    /// <summary>An https or http address a message is POSTed to as plain text, its subject in a Title header (ntfy's way).</summary>
    public string Webhook { get; set; } = "";
    public string SmtpHost { get; set; } = "";
    public int SmtpPort { get; set; } = 587;
    public string SmtpUser { get; set; } = "";
    public string SmtpPassword { get; set; } = "";
    public string From { get; set; } = "";
    public string To { get; set; } = "";
    /// <summary>A message when a device asks for the first time.</summary>
    public bool NewDevices { get; set; } = true;
    /// <summary>A message when a device asks for something blocked to be opened.</summary>
    public bool Requests { get; set; } = true;
    /// <summary>The week's numbers, on Monday morning.</summary>
    public bool Digest { get; set; }
    /// <summary>The profile a device new to the network is put in; none: it follows the home's settings.</summary>
    public string? Quarantine { get; set; }
    /// <summary>The Monday of the last digest sent.</summary>
    public DateTime? LastDigest { get; set; }

    public bool Any => Webhook.Length > 0 || (SmtpHost.Length > 0 && To.Length > 0);

    /// <summary>Null when it reads, else what is wrong.</summary>
    public string? Problem() =>
        Webhook is not { Length: <= 500 } || (Webhook.Length > 0 && !(Uri.TryCreate(Webhook, UriKind.Absolute, out var u) && u.Scheme is "https" or "http")) ? "The web address is an http(s) address, like https://ntfy.sh/your-topic."
        : SmtpHost is not { Length: <= 200 } || SmtpUser is not { Length: <= 200 } || SmtpPassword is not { Length: <= 500 } || SmtpPort is < 1 or > 65535 ? "The mail server is a name and a port, like smtp.example.com and 587."
        : SmtpHost.Length > 0 && !(Address(From) && Address(To)) ? "Give the address the mail comes from and the one it goes to."
        : null;

    static bool Address(string? text) => text is { Length: > 2 and <= 200 } && MailAddress.TryCreate(text, out _);
}

/// <summary>Sends a short message both ways set; what went wrong the last time is kept to show.</summary>
public sealed class Notifier(Store store)
{
    static readonly HttpClient web = new() { Timeout = TimeSpan.FromSeconds(15) };
    public string? LastError { get; private set; }

    public async Task<string?> Send(string subject, string body)
    {
        var s = store.Read(c => c.Notify);
        var problems = new List<string>();
        if (s.Webhook.Length > 0)
            try
            {
                using var message = new HttpRequestMessage(HttpMethod.Post, s.Webhook) { Content = new StringContent(body, Encoding.UTF8, "text/plain") };
                message.Headers.TryAddWithoutValidation("Title", Ascii(subject));
                using var r = await web.SendAsync(message);
                if (!r.IsSuccessStatusCode) problems.Add($"The web address answered {(int)r.StatusCode}.");
            }
            catch (Exception x) when (x is HttpRequestException or TaskCanceledException or InvalidOperationException) { problems.Add("The web address: " + x.Message); }
        if (s.SmtpHost.Length > 0 && s.To.Length > 0)
            try
            {
                using var smtp = new SmtpClient(s.SmtpHost, s.SmtpPort) { EnableSsl = true, Timeout = 15000 };
                if (s.SmtpUser.Length > 0) smtp.Credentials = new NetworkCredential(s.SmtpUser, s.SmtpPassword);
                using var mail = new MailMessage(s.From, s.To, subject, body);
                await smtp.SendMailAsync(mail);
            }
            catch (Exception x) when (x is SmtpException or IOException or FormatException or InvalidOperationException or System.Security.Authentication.AuthenticationException)
            { problems.Add("Mail: " + (x.InnerException?.Message ?? x.Message)); }
        LastError = problems.Count > 0 ? string.Join(" ", problems) : null;
        if (LastError is not null) Console.WriteLine("Notification not sent: " + LastError);
        return LastError;
    }

    // a header takes ASCII only: other letters are left out of the title, the body has them
    static string Ascii(string text) => new(text.Where(c => c is >= ' ' and < '\u007f').ToArray());
}

/// <summary>A device asking for a blocked name to be opened, waiting for the one who runs the filter to say; with a note from its user, from the page for blocked names.</summary>
public sealed record UnblockRequest(string Id, DateTime Time, string Address, string Name, string Reason, string? Note = null);
