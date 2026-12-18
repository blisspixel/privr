using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Controls;
using System.Windows.Input;

namespace Privr.Preview;

public partial class App : Application
{
    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        if (e.Args is ["--self-test"])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try
            {
                var window = new ReviewWindow();
                await Engine.Test();
                window.Close();
                Shutdown(0);
            }
            catch { Shutdown(1); }
            return;
        }
        using var identity = WindowsIdentity.GetCurrent();
        if (e.Args.Length != 0 || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            MessageBox.Show("Open privr normally without administrator rights or arguments.", "privr");
            Shutdown(2);
            return;
        }
        new ReviewWindow().Show();
    }
}

// Only preview JSON crosses this boundary. All mutation, validation, progress,
// consent and undo stay in the foreground Rust terminal process.
internal static class Engine
{
    private static readonly string Exe = Path.Combine(AppContext.BaseDirectory, "privr.exe");

    internal static ProcessStartInfo Terminal() => new(Exe)
    {
        UseShellExecute = true,
        WorkingDirectory = AppContext.BaseDirectory,
        ArgumentList = { "tidy" }
    };

    internal static JsonElement Parse(string json, bool files)
    {
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.GetProperty("schema").GetInt32() != 1 || !root.GetProperty("preview").GetBoolean())
            throw new InvalidDataException();
        var review = root.GetProperty("review");
        if (review.GetProperty(files ? "privacy" : "files").ValueKind != JsonValueKind.Null ||
            review.GetProperty(files ? "files" : "privacy").ValueKind !=
                (files ? JsonValueKind.Array : JsonValueKind.Object))
            throw new InvalidDataException();
        return review.Clone();
    }

    internal static async Task<JsonElement> Read(bool files, CancellationToken token, string? fixture = null)
    {
        var start = new ProcessStartInfo(Exe)
        {
            WorkingDirectory = AppContext.BaseDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            ArgumentList = { "tidy", "--preview", files ? "--files-only" : "--settings-only", "--format", "json", "--no-input" }
        };
        if (fixture != null)
        {
            foreach (var name in new[] { "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOME", "CARGO_HOME" })
                start.Environment[name] = fixture;
        }
        token.ThrowIfCancellationRequested();
        using var process = Process.Start(start) ?? throw new InvalidOperationException();
        using var registration = token.Register(() =>
        {
            try { if (!process.HasExited) process.Kill(); }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
        });
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        await Task.WhenAll(output, errors);
        token.ThrowIfCancellationRequested();
        if (process.ExitCode != 0 || (await errors).Length != 0) throw new InvalidDataException();
        return Parse(await output, files);
    }

    internal static async Task Test()
    {
        if (!Terminal().ArgumentList.SequenceEqual(new[] { "tidy" })) throw new InvalidDataException();
        foreach (var invalid in new[] { """{"schema":2,"preview":true}""", """{"schema":1,"preview":false}""" })
        {
            try { Parse(invalid, true); throw new InvalidOperationException(); }
            catch (InvalidDataException) { }
        }
        const string sample = """{"schema":1,"preview":true,"review":{"files":null,"privacy":{"pass":1},"fixes":[]}}""";
        if (Parse(sample, false).GetProperty("privacy").GetProperty("pass").GetInt32() != 1)
            throw new InvalidDataException();
        var root = Directory.CreateTempSubdirectory("privr-preview-");
        try
        {
            var path = Path.Combine(root.CreateSubdirectory(@".cargo\registry\cache").FullName, "sample.crate");
            File.WriteAllBytes(path, [1, 2, 3]);
            using var stopped = new CancellationTokenSource();
            stopped.Cancel();
            try { await Read(true, stopped.Token, root.FullName); throw new InvalidOperationException(); }
            catch (OperationCanceledException) { }
            var data = await Read(true, CancellationToken.None, root.FullName);
            var item = data.GetProperty("files").EnumerateArray().Single();
            if (item.GetProperty("id").GetString() != "dev.residue.cargo-cache" ||
                item.GetProperty("bytes").GetInt64() != 3 || item.GetProperty("skipped").GetBoolean() ||
                !File.Exists(path)) throw new InvalidDataException();
        }
        finally { root.Delete(true); }
    }
}

public partial class ReviewWindow : Window
{
    private CancellationTokenSource? active;

    public ReviewWindow()
    {
        InitializeComponent();
        ContentRendered += StartOnce;
        Closed += (_, _) => active?.Cancel();
    }

    private async void StartOnce(object? sender, EventArgs e)
    {
        ContentRendered -= StartOnce;
        await Scan();
    }

    private static void Update(TextBlock field, string text)
    {
        field.Text = text;
        UIElementAutomationPeer.FromElement(field)?.RaiseAutomationEvent(AutomationEvents.LiveRegionChanged);
    }

    private async Task<bool> LoadSection(bool files, CancellationToken token)
    {
        var status = files ? FileStatus : PrivacyStatus;
        var list = files ? Files : Fixes;
        list.Items.Clear();
        Update(status, files ? "Measuring caches and old temporary files..." : "Checking settings...");
        try
        {
            var data = await Engine.Read(files, token);
            token.ThrowIfCancellationRequested();
            var items = data.GetProperty(files ? "files" : "fixes").EnumerateArray().ToArray();
            if (files)
            {
                long bytes = 0;
                int skipped = 0;
                foreach (var item in items)
                {
                    var skip = item.GetProperty("skipped").GetBoolean();
                    var size = item.GetProperty("bytes").GetInt64();
                    if (skip) skipped++; else bytes = checked(bytes + size);
                    list.Items.Add(new TextBlock { Text = item.GetProperty("title").GetString() +
                        "    " + (skip ? "Skipped" : Size(size)) });
                }
                Update(status, $"{Size(bytes)} estimated   /   {skipped} targets skipped");
            }
            else
            {
                var summary = data.GetProperty("privacy");
                int Count(string key) => summary.GetProperty(key).GetInt32();
                var unknown = Count("unknown") + Count("not_checked") + Count("error");
                foreach (var fix in items)
                    list.Items.Add(new TextBlock { Text = fix.GetProperty("title").GetString() +
                        "    " + fix.GetProperty("from").GetString() + " to " + fix.GetProperty("to").GetString() });
                Update(status, $"{Count("pass")} passing   /   {items.Length} fixes   /   " +
                    $"{Count("drift") - items.Length} other drift   /   {Count("review")} review   /   {unknown} unknown");
            }
            return true;
        }
        catch (Exception)
        {
            list.Items.Clear();
            Update(status, token.IsCancellationRequested ? "Scan stopped." : "Preview unavailable. Check the matching privr installation.");
            return false;
        }
    }

    private static string Size(long n) => n switch
    {
        >= 1073741824 => $"{n / 1073741824d:N2} GiB",
        >= 1048576 => $"{n / 1048576d:N2} MiB",
        >= 1024 => $"{n / 1024d:N2} KiB",
        _ => $"{n} B"
    };

    private async Task Scan()
    {
        if (active != null) return;
        using var request = new CancellationTokenSource();
        active = request;
        Refresh.Content = "_Stop scan";
        Review.IsEnabled = false;
        var results = await Task.WhenAll(LoadSection(false, request.Token), LoadSection(true, request.Token));
        Review.IsEnabled = !request.IsCancellationRequested && results.All(ok => ok);
        Refresh.Content = "_Check again";
        active = null;
    }

    private async void Toggle(object sender, RoutedEventArgs e)
    {
        if (active != null) active.Cancel();
        else await Scan();
    }

    private void HandleKey(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Escape) return;
        if (active != null) active.Cancel();
        else Close();
        e.Handled = true;
    }

    private void OpenTerminal(object sender, RoutedEventArgs e)
    {
        try
        {
            using var terminal = Process.Start(Engine.Terminal()) ?? throw new InvalidOperationException();
            Close();
        }
        catch (Exception)
        {
            MessageBox.Show(this, "Could not start privr. Run privr tidy in a terminal.", "privr");
        }
    }

    private void Dismiss(object sender, RoutedEventArgs e) => Close();
}
