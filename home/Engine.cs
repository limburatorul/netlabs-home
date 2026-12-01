namespace NetLabs;

// The two things Net Labs' DNS engine (Rules.cs, DnsServer.cs, DnsStats.cs, FilterList.cs, linked from src/NetLabs)
// takes from the Windows app, given here the server's way.

/// <summary>Net Labs keeps its data in %APPDATA%; Net Labs Home in its data folder (/var/lib/netlabs-home, /data).</summary>
static class Settings
{
    public static readonly string Folder = NetLabsHome.Store.Folder;
}

/// <summary>
/// Net Labs runs as administrator and writes the user's folder with the user's rights, never through a link
/// (Connector.cs). Net Labs Home is its own user in a folder only it can open: plain files, each written whole.
/// </summary>
static class UserFile
{
    public static string? Read(string path, long max)
    {
        var file = new FileInfo(path);
        return file.Exists && file.Length <= max ? File.ReadAllText(path) : null;
    }

    public static void Write(string path, string text, bool append = false)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        if (append) { File.AppendAllText(path, text); return; }
        string temp = path + ".new";
        File.WriteAllText(temp, text);
        File.Move(temp, path, overwrite: true);
    }

    public static void Write(string path, byte[] bytes, int length)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        string temp = path + ".new";
        using (var file = File.Create(temp)) file.Write(bytes, 0, length);
        File.Move(temp, path, overwrite: true);
    }

    public static void Delete(string path) => File.Delete(path);
    public static T AsUser<T>(Func<T> work) => work();
    public static void AsUser(Action work) => work();
}
