using System.Diagnostics;

namespace NetLabsHome;

/// <summary>
/// "netlabs-home up", as Pi-hole has "pihole -up": the newest version now, the way this copy was installed. The
/// Dashboard shows the same command when a newer version is out (Program's /status).
/// </summary>
static class Up
{
    // the package's own update (package.sh): the newest netlabs-home from its signed repository, nothing else
    const string Script = "/usr/lib/netlabs-home/update";

    public static bool Docker => Environment.GetEnvironmentVariable("NETLABS_HOME_BIND") == "any";

    /// <summary>
    /// How this copy is updated, and the command for it where there is one: "package" (apt or dnf, by its update
    /// script), "arch" (pacman, with the system's updates: one package alone isn't safe there), "docker" (the image
    /// pulled again on the host), "download" (Windows, macOS, a copy put there by hand: the new one from the page).
    /// </summary>
    public static (string Kind, string? Command) How =>
        Docker ? ("docker", "docker compose pull && docker compose up -d")
        : File.Exists(Script) ? ("package", "sudo netlabs-home up")
        : OperatingSystem.IsLinux() && File.Exists("/usr/bin/pacman") ? ("arch", "sudo pacman -Syu")
        : ("download", null);

    public static int Run(string version)
    {
        var (kind, command) = How;
        switch (kind)
        {
            case "docker":
                Console.WriteLine($"A container can't replace its own image. On the Docker host, in the folder of compose.yaml:\n\n  {command}\n");
                return 0;
            case "arch":
                Console.WriteLine($"On Arch, Net Labs Home comes with the system's updates:\n\n  {command}\n");
                return 0;
            case "download":
                Console.WriteLine("This copy wasn't installed from Net Labs Home's repository. Get the newest one from\nhttps://protagonistlabs.app/netlabs-home/ and install it over this one.");
                return 0;
        }
        if (!Environment.IsPrivilegedProcess)
        {
            Console.Error.WriteLine("Updating needs root:\n\n  sudo netlabs-home up\n");
            return 1;
        }
        Console.WriteLine($"Net Labs Home {version}: looking for a newer version… (on a slow disk the install takes a few minutes: let it finish)");
        using var update = Process.Start(Script);   // in this terminal: what apt or dnf says is seen
        update.WaitForExit();
        if (update.ExitCode != 0)
        {
            Console.Error.WriteLine("The update didn't go through: what went wrong is above.");
            Console.Error.WriteLine("If it says a lock is held, another update or install is still at work (or was stopped with Ctrl+Z: bring it back");
            Console.Error.WriteLine("with fg): let it finish, then run this again.");
            return update.ExitCode;
        }
        // the file on disk is the new version's now, if there was one: asked what it is
        using var asked = Process.Start(new ProcessStartInfo("/opt/netlabs-home/netlabs-home", "--version") { RedirectStandardOutput = true })!;
        string now = asked.StandardOutput.ReadToEnd().Trim();
        asked.WaitForExit();
        Console.WriteLine(now == version ? $"{version} is the newest version." : $"Updated to {now}; the service was started again.");
        return 0;
    }
}
