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
                await window.TestReadiness();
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
internal enum Section { Privacy, Caches, Temp }

internal static class Engine
{
    private static readonly string Exe = Path.Combine(AppContext.BaseDirectory, "privr.exe");

    internal static ProcessStartInfo Terminal(bool includeTemp)
    {
        var start = new ProcessStartInfo(Exe)
        {
            UseShellExecute = true,
            WorkingDirectory = AppContext.BaseDirectory,
            ArgumentList = { "tidy" }
        };
        if (!includeTemp)
        {
            start.ArgumentList.Add("--exclude");
            start.ArgumentList.Add("temp");
        }
        return start;
    }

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

    internal static async Task<JsonElement> Read(Section section, CancellationToken token, string? fixture = null)
    {
        bool files = section != Section.Privacy;
        var start = new ProcessStartInfo(Exe)
        {
            WorkingDirectory = AppContext.BaseDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            ArgumentList = { "tidy", "--preview", files ? "--files-only" : "--settings-only", "--format", "json", "--no-input" }
        };
        if (files)
        {
            start.ArgumentList.Add("--exclude");
            start.ArgumentList.Add(section == Section.Temp ? "caches" : "temp");
        }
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
        if (!Terminal(false).ArgumentList.SequenceEqual(new[] { "tidy", "--exclude", "temp" }) ||
            !Terminal(true).ArgumentList.SequenceEqual(new[] { "tidy" })) throw new InvalidDataException();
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
            var old = Path.Combine(root.CreateSubdirectory("Temp").FullName, "old.tmp");
            File.WriteAllBytes(old, [1, 2]);
            File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddDays(-10));
            using var stopped = new CancellationTokenSource();
            stopped.Cancel();
            try { await Read(Section.Caches, stopped.Token, root.FullName); throw new InvalidOperationException(); }
            catch (OperationCanceledException) { }
            var temp = Read(Section.Temp, CancellationToken.None, root.FullName);
            var data = await Read(Section.Caches, CancellationToken.None, root.FullName);
            var temporary = (await temp).GetProperty("files").EnumerateArray().Single();
            if (temporary.GetProperty("id").GetString() != "windows.residue.temp" ||
                temporary.GetProperty("bytes").GetInt64() != 2 || !File.Exists(old)) throw new InvalidDataException();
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

    private async Task<bool> LoadSection(Section section, CancellationToken token)
    {
        bool files = section != Section.Privacy;
        var status = section == Section.Temp ? TempStatus : files ? FileStatus : PrivacyStatus;
        var list = section == Section.Temp ? TempFiles : files ? Files : Fixes;
        list.Items.Clear();
        Update(status, section == Section.Temp ? "Checking older temporary files separately..." :
            files ? "Measuring caches..." : "Checking settings...");
        try
        {
            var data = await Engine.Read(section, token);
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

    internal async Task TestReadiness()
    {
        var slow = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var scan = Scan((section, _) => section == Section.Temp ? slow.Task : Task.FromResult(true));
        if (!Review.IsEnabled || IncludeTemp.IsEnabled || TempSelected || scan.IsCompleted)
            throw new InvalidOperationException();
        slow.SetResult(true);
        await scan;
        if (!IncludeTemp.IsEnabled || TempSelected || !Command.Text.EndsWith("--exclude temp", StringComparison.Ordinal))
            throw new InvalidOperationException();
        IncludeTemp.IsChecked = true;
        if (!TempSelected || Command.Text != "privr tidy --preview") throw new InvalidOperationException();
        await Scan((section, _) => Task.FromResult(section != Section.Temp));
        if (!Review.IsEnabled || IncludeTemp.IsEnabled || TempSelected || !Command.Text.EndsWith("--exclude temp", StringComparison.Ordinal))
            throw new InvalidOperationException();
        foreach (var failure in new[] { Section.Privacy, Section.Caches })
        {
            await Scan((section, _) => Task.FromResult(section != failure));
            if (Review.IsEnabled || IncludeTemp.IsEnabled) throw new InvalidOperationException();
        }
    }

    private Task Scan() => Scan(LoadSection);

    private async Task Scan(Func<Section, CancellationToken, Task<bool>> load)
    {
        if (active != null) return;
        using var request = new CancellationTokenSource();
        active = request;
        Refresh.Content = "_Stop scan";
        Review.IsEnabled = false;
        IncludeTemp.IsChecked = false;
        IncludeTemp.IsEnabled = false;
        var privacy = load(Section.Privacy, request.Token);
        var files = load(Section.Caches, request.Token);
        var temp = load(Section.Temp, request.Token);
        var results = await Task.WhenAll(privacy, files);
        Review.IsEnabled = !request.IsCancellationRequested && results.All(ok => ok);
        // Never broaden an enabled action when a slower scan finishes.
        IncludeTemp.IsEnabled = await temp && !request.IsCancellationRequested && Review.IsEnabled;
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

    private bool TempSelected => IncludeTemp.IsEnabled && IncludeTemp.IsChecked == true;

    private void SelectionChanged(object sender, RoutedEventArgs e)
    {
        Command.Text = TempSelected ? "privr tidy --preview" : "privr tidy --preview --exclude temp";
    }

    private void OpenTerminal(object sender, RoutedEventArgs e)
    {
        try
        {
            using var terminal = Process.Start(Engine.Terminal(TempSelected)) ?? throw new InvalidOperationException();
            Close();
        }
        catch (Exception)
        {
            MessageBox.Show(this, "Could not start privr. Run the preview command in a terminal.", "privr");
        }
    }

    private void Dismiss(object sender, RoutedEventArgs e) => Close();
}
