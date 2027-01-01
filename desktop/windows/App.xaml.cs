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
#if DOCUMENTATION
        if (e.Args is ["--capture-docs"])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try { await new ReviewWindow().Capture(); Shutdown(0); }
            catch (Exception error) { Console.Error.WriteLine(error); Shutdown(1); }
            return;
        }
#endif
        if (e.Args is ["--self-test"])
        {
            ShutdownMode = ShutdownMode.OnExplicitShutdown;
            try
            {
                var window = new ReviewWindow();
                await Engine.Test();
                await Engine.TestUpdates();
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

// Cleanup and privacy changes, consent and undo stay in the Rust terminal.
// Only a separate explicit update action can replace the sibling CLI.
internal enum Section { Privacy, Caches, Temp }

internal static partial class Engine
{
    private static readonly string Exe = Path.Combine(AppContext.BaseDirectory, "privr.exe");

    internal static string Target(string? id)
    {
        if (string.IsNullOrEmpty(id) || id.Length > 128 || !char.IsAsciiLetterLower(id[0]) ||
            id.Any(c => !(char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '.' or '-')))
            throw new InvalidDataException();
        return id;
    }

    internal static ProcessStartInfo Terminal(IEnumerable<string> ids)
    {
        var start = new ProcessStartInfo(Exe)
        {
            UseShellExecute = true,
            WorkingDirectory = AppContext.BaseDirectory,
            ArgumentList = { "tidy" }
        };
        var seen = new HashSet<string>();
        foreach (var id in ids)
        {
            if (!seen.Add(Target(id))) throw new InvalidDataException();
            start.ArgumentList.Add("--only");
            start.ArgumentList.Add(id);
        }
        if (seen.Count == 0) throw new InvalidDataException();
        return start;
    }

    internal static JsonElement Parse(string json, Section section)
    {
        bool files = section != Section.Privacy;
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;
        if (root.GetProperty("schema").GetInt32() != 1 || !root.GetProperty("preview").GetBoolean())
            throw new InvalidDataException();
        var review = root.GetProperty("review");
        if (review.GetProperty(files ? "privacy" : "files").ValueKind != JsonValueKind.Null ||
            review.GetProperty(files ? "files" : "privacy").ValueKind !=
                (files ? JsonValueKind.Array : JsonValueKind.Object))
            throw new InvalidDataException();
        var fixes = review.GetProperty("fixes");
        if (files && fixes.GetArrayLength() != 0) throw new InvalidDataException();
        var ids = new HashSet<string>();
        foreach (var item in (files ? review.GetProperty("files") : fixes).EnumerateArray())
        {
            var id = Target(item.GetProperty("id").GetString());
            if (!ids.Add(id)) throw new InvalidDataException();
            bool allowed = section switch
            {
                Section.Privacy => id is "windows.advertising.id" or "windows.browser.edge.telemetry",
                Section.Temp => IsTemp(id),
                Section.Caches => id.Contains(".residue.", StringComparison.Ordinal) && !IsTemp(id),
                _ => false
            };
            if (!allowed) throw new InvalidDataException();
        }
        return review.Clone();

        static bool IsTemp(string id) => id is "windows.residue.temp" or
            "windows.residue.delivery-optimization" or "windows.residue.crash-dumps" or "windows.residue.wer-reports";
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
            if (section == Section.Caches)
            {
                // Old crash dumps are offered with old temporary files.
                start.ArgumentList.Add("--exclude");
                start.ArgumentList.Add("crash");
            }
        }
        if (fixture != null) Isolate(start, fixture);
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
        return Parse(await output, section);
    }

    private static void Isolate(ProcessStartInfo start, string fixture)
    {
        foreach (var name in new[] { "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HOME", "CARGO_HOME" })
            start.Environment[name] = fixture;
    }

    internal static async Task Test()
    {
        const string cargo = "dev.residue.cargo-cache", tempId = "windows.residue.temp";
        if (!Terminal([cargo]).ArgumentList.SequenceEqual(new[] { "tidy", "--only", cargo }) ||
            !Terminal([cargo, tempId]).ArgumentList.SequenceEqual(new[] { "tidy", "--only", cargo, "--only", tempId }))
            throw new InvalidDataException();
        foreach (string[] bad in new string[][] { [], [""], ["--yes"], ["a b"], ["../file"], [cargo, cargo] })
        {
            try { Terminal(bad); throw new InvalidOperationException(); }
            catch (InvalidDataException) { }
        }
        foreach (var invalid in new[] { """{"schema":2,"preview":true}""", """{"schema":1,"preview":false}""" })
        {
            try { Parse(invalid, Section.Caches); throw new InvalidOperationException(); }
            catch (InvalidDataException) { }
        }
        const string sample = """{"schema":1,"preview":true,"review":{"files":null,"privacy":{"pass":1},"fixes":[]}}""";
        if (Parse(sample, Section.Privacy).GetProperty("privacy").GetProperty("pass").GetInt32() != 1)
            throw new InvalidDataException();
        const string one = """{"schema":1,"preview":true,"review":{"files":[{"id":"windows.residue.temp"}],"privacy":null,"fixes":[]}}""";
        Parse(one, Section.Temp);
        foreach (var bad in new[] { one, one.Replace(tempId, "windows.advertising.id"),
            one.Replace(tempId, "windows.residue.delivery-optimization"),
            one.Replace(tempId, cargo).Replace("[]", "[{}]"),
            one.Replace(tempId, cargo).Replace("}]", "},{\"id\":\"dev.residue.cargo-cache\"}]") })
        {
            try { Parse(bad, Section.Caches); throw new InvalidOperationException(); }
            catch (InvalidDataException) { }
        }
        var root = Directory.CreateTempSubdirectory("privr-preview-");
        try
        {
            var path = Path.Combine(root.CreateSubdirectory(@".cargo\registry\cache").FullName, "sample.crate");
            File.WriteAllBytes(path, [1, 2, 3]);
            var old = Path.Combine(root.CreateSubdirectory("Temp").FullName, "old.tmp");
            File.WriteAllBytes(old, [1, 2]);
            File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddDays(-10));
            var dump = Path.Combine(root.CreateSubdirectory("CrashDumps").FullName, "app.exe.1.dmp");
            File.WriteAllBytes(dump, [1, 2, 3, 4]);
            File.SetLastWriteTimeUtc(dump, DateTime.UtcNow.AddDays(-10));
            using var stopped = new CancellationTokenSource();
            stopped.Cancel();
            try { await Read(Section.Caches, stopped.Token, root.FullName); throw new InvalidOperationException(); }
            catch (OperationCanceledException) { }
            var temp = Read(Section.Temp, CancellationToken.None, root.FullName);
            var data = await Read(Section.Caches, CancellationToken.None, root.FullName);
            var older = (await temp).GetProperty("files").EnumerateArray()
                .ToDictionary(file => file.GetProperty("id").GetString()!, file => file.GetProperty("bytes").GetInt64());
            if (older.Count != 2 || older["windows.residue.temp"] != 2 || older["windows.residue.crash-dumps"] != 4 ||
                !File.Exists(old) || !File.Exists(dump)) throw new InvalidDataException();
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
        Appearance.SelectedIndex = Accent.SelectedIndex = 0;
        RefreshSelection();
        ApplyColors();
        ContentRendered += StartOnce;
        SystemParameters.StaticPropertyChanged += ThemeChanged;
        Closed += (_, _) =>
        {
            SystemParameters.StaticPropertyChanged -= ThemeChanged;
            active?.Cancel();
        };
    }

    private void ThemeChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SystemParameters.HighContrast)) StyleChanged(this, new RoutedEventArgs());
        else ApplyColors();
    }

    protected override void OnPropertyChanged(DependencyPropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (e.Property == BackgroundProperty && IsInitialized && Appearance != null) ApplyColors();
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
        Update(status, section == Section.Temp ? "Checking older temporary files and crash dumps separately..." :
            files ? "Measuring caches..." : "Checking settings...");
        try
        {
            var data = await Engine.Read(section, token);
            token.ThrowIfCancellationRequested();
            Present(section, data);
            return true;
        }
        catch (Exception)
        {
            list.Items.Clear();
            Update(status, token.IsCancellationRequested ? "Scan stopped." : "Preview unavailable. Check the matching privr installation.");
            return false;
        }
    }

    private void Present(Section section, JsonElement data)
    {
        bool files = section != Section.Privacy;
        var status = section == Section.Temp ? TempStatus : files ? FileStatus : PrivacyStatus;
        var list = section == Section.Temp ? TempFiles : files ? Files : Fixes;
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
                if (size < 0) throw new InvalidDataException();
                AddOption(list, item.GetProperty("id").GetString(), item.GetProperty("title").GetString() +
                    "    " + (skip ? "Skipped" : Size(size)), size, skip);
            }
            int count = items.Length - skipped;
            var label = section == Section.Temp ? $"{Size(bytes)} eligible" :
                $"{Size(bytes)} in {count} " + (count == 1 ? "cache" : "caches");
            Update(status, skipped > 0 ? $"{label}   /   {skipped} skipped" : label);
        }
        else
        {
            var summary = data.GetProperty("privacy");
            int Count(string key) => summary.GetProperty(key).GetInt32();
            var unknown = Count("unknown") + Count("not_checked") + Count("error");
            foreach (var fix in items)
            {
                var id = fix.GetProperty("id").GetString();
                string label = id switch
                {
                    "windows.advertising.id" => "Turn off advertising ID",
                    "windows.browser.edge.telemetry" => "Limit Edge to required diagnostics",
                    _ => throw new InvalidDataException()
                };
                AddOption(list, id, label, 0, false);
                if (id == "windows.browser.edge.telemetry")
                {
                    var note = new TextBlock { Text = "Restart Edge after changing.", Margin = new Thickness(32, 0, 0, 3), FontSize = 13 };
                    note.SetResourceReference(TextBlock.ForegroundProperty, "Soft");
                    list.Items.Add(note);
                }
            }
            var counts = new List<string> { $"{Count("pass")} passing" };
            if (items.Length > 0) counts.Add(items.Length == 1 ? "1 fix" : $"{items.Length} fixes");
            int other = Count("drift") - items.Length;
            if (other > 0) counts.Add($"{other} other drift");
            if (Count("review") > 0) counts.Add($"{Count("review")} review");
            if (unknown > 0) counts.Add($"{unknown} unknown");
            Update(status, string.Join("   /   ", counts));
        }
    }

    private static string Size(long n) => n switch
    {
        >= 1073741824 => $"{n / 1073741824d:N2} GiB",
        >= 1048576 => $"{n / 1048576d:N2} MiB",
        >= 1024 => $"{n / 1024d:N2} KiB",
        _ => $"{n} B"
    };

    private sealed record Choice(string Id, long Bytes);
    private bool ready;
    private bool installing;

    private void AddOption(ItemsControl list, string? id, string text, long bytes, bool skip)
    {
        var box = new CheckBox
        {
            Content = new TextBlock { Text = text },
            IsEnabled = !skip,
            IsChecked = !skip,
            Margin = new Thickness(0, 4, 0, 2),
            Tag = new Choice(Engine.Target(id), bytes)
        };
        System.Windows.Automation.AutomationProperties.SetName(box, text);
        box.Checked += SelectionChanged;
        box.Unchecked += SelectionChanged;
        list.Items.Add(box);
    }

    private static IEnumerable<CheckBox> Available(ItemsControl list) =>
        list.Items.OfType<CheckBox>().Where(item => item.IsEnabled);

    private static IEnumerable<Choice> Chosen(ItemsControl list) =>
        Available(list).Where(item => item.IsChecked == true).Select(item => (Choice)item.Tag);

    private IEnumerable<Choice> Selection() =>
        Chosen(Fixes).Concat(Chosen(Files)).Concat(TempSelected ? Chosen(TempFiles) : []);

    private void SelectGroup(object sender, RoutedEventArgs e)
    {
        var group = (CheckBox)sender;
        bool on = group.IsChecked == true;
        var list = group == AllCaches ? Files : Fixes;
        foreach (var item in Available(list)) item.IsChecked = on;
        RefreshSelection();
    }

    private static void SyncGroup(ItemsControl list, CheckBox group)
    {
        int all = Available(list).Count(), selected = Chosen(list).Count();
        group.Visibility = all > 0 ? Visibility.Visible : Visibility.Collapsed;
        group.IsChecked = selected == 0 ? false : selected == all ? true : null;
    }

    private void RefreshSelection()
    {
        SyncGroup(Files, AllCaches);
        SyncGroup(Fixes, AllFixes);
        TempFiles.Visibility = TempSelected ? Visibility.Visible : Visibility.Collapsed;
        var selected = Selection().ToArray();
        // A check is not a verified repair. Show wear only for known work,
        // never while waiting, after a failed scan or when nothing is offered.
        bool actionable = ready && (Available(Files).Any() || Available(Fixes).Any() || IncludeTemp.IsEnabled);
        Worn.Visibility = actionable ? Visibility.Visible : Visibility.Collapsed;
        Neutral.Visibility = actionable ? Visibility.Collapsed : Visibility.Visible;
        Review.IsEnabled = ready && !installing && selected.Length > 0;
        Command.Text = "";
        if (!Review.IsEnabled)
        {
            Update(Selected, installing ? "Updating the CLI..." : !ready ? "Waiting for caches and privacy." :
                selected.Length == 0 && !Available(Files).Any() && !Available(Fixes).Any() && !IncludeTemp.IsEnabled ?
                "No quick changes available." : "Select a cache or setting to review.");
            return;
        }
        try
        {
            var args = Engine.Terminal(selected.Select(item => item.Id)).ArgumentList;
            Command.Text = "privr tidy --preview " + string.Join(" ", args.Skip(1));
            int fixes = Chosen(Fixes).Count();
            var parts = new List<string>();
            if (selected.Length > fixes) parts.Add(Size(selected.Sum(item => item.Bytes)));
            if (fixes > 0) parts.Add(fixes == 1 ? "1 privacy fix" : $"{fixes} privacy fixes");
            Update(Selected, string.Join(" and ", parts) + " selected");
        }
        catch (Exception)
        {
            Review.IsEnabled = false;
            Command.Text = "";
            Update(Selected, "Inconsistent selection. Check again.");
        }
    }

    internal async Task TestReadiness()
    {
        foreach (int width in new[] { 870, 375, 870 })
        {
            Surface.Measure(new System.Windows.Size(width, 680));
            Surface.Arrange(new Rect(0, 0, width, 680));
            Surface.UpdateLayout();
            if (Grid.GetRow(CleanupCard) != (width == 375 ? 1 : 0) || Review.ActualHeight == 0)
                throw new InvalidOperationException();
        }
        foreach (int mode in new[] { 1, 2, 0 }) Appearance.SelectedIndex = mode;
        foreach (int color in new[] { 1, 2, 3, 4, 0 }) Accent.SelectedIndex = color;
        const string regular = "privr tidy --preview --only windows.advertising.id --only dev.residue.cargo-cache";
        void Seed(Section section)
        {
            if (section == Section.Caches)
            {
                AddOption(Files, "dev.residue.cargo-cache", "Cargo", 3, false);
                AddOption(Files, "dev.residue.npm-cache", "Skipped", 1, true);
            }
            else if (section == Section.Privacy) AddOption(Fixes, "windows.advertising.id", "Ad ID", 0, false);
            else AddOption(TempFiles, "windows.residue.temp", "Temp", 2, false);
        }
        var slow = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var scan = Scan((section, _) =>
        {
            Seed(section);
            return section == Section.Temp ? slow.Task : Task.FromResult(true);
        });
        if (Worn.Visibility != Visibility.Visible || !Review.IsEnabled || IncludeTemp.IsEnabled || TempSelected || scan.IsCompleted || Command.Text != regular)
            throw new InvalidOperationException();
        slow.SetResult(true);
        await scan;
        if (!IncludeTemp.IsEnabled || TempSelected || Command.Text != regular)
            throw new InvalidOperationException();
        IncludeTemp.IsChecked = true;
        if (!TempSelected || Command.Text != regular + " --only windows.residue.temp")
            throw new InvalidOperationException();
        Available(Files).Single().IsChecked = false;
        if (Command.Text.Contains("dev.residue") || Selected.Text.Contains("5 B")) throw new InvalidOperationException();
        IncludeTemp.IsChecked = false;
        if (Command.Text != "privr tidy --preview --only windows.advertising.id") throw new InvalidOperationException();
        Available(Fixes).Single().IsChecked = false;
        if (Review.IsEnabled || Command.Text.Length != 0) throw new InvalidOperationException();
        await Scan((section, _) => { Seed(section); return Task.FromResult(section != Section.Temp); });
        if (!Review.IsEnabled || IncludeTemp.IsEnabled || TempSelected || Command.Text != regular)
            throw new InvalidOperationException();
        foreach (var failure in new[] { Section.Privacy, Section.Caches })
        {
            await Scan((section, _) => { Seed(section); return Task.FromResult(section != failure); });
            if (Review.IsEnabled || IncludeTemp.IsEnabled || Worn.Visibility == Visibility.Visible ||
                !Selected.Text.Contains("unavailable")) throw new InvalidOperationException();
        }
        await Scan((_, _) => Task.FromResult(true));
        if (Review.IsEnabled || IncludeTemp.IsEnabled || Neutral.Visibility != Visibility.Visible)
            throw new InvalidOperationException();
    }

    private Task Scan() => Scan(LoadSection);

    private async Task Scan(Func<Section, CancellationToken, Task<bool>> load)
    {
        if (active != null) return;
        using var request = new CancellationTokenSource();
        active = request;
        Refresh.Content = "_Stop scan";
        ready = false;
        Fixes.Items.Clear();
        Files.Items.Clear();
        TempFiles.Items.Clear();
        RefreshSelection();
        IncludeTemp.IsChecked = false;
        IncludeTemp.IsEnabled = false;
        var privacy = load(Section.Privacy, request.Token);
        var files = load(Section.Caches, request.Token);
        var temp = load(Section.Temp, request.Token);
        var results = await Task.WhenAll(privacy, files);
        ready = !request.IsCancellationRequested && results.All(ok => ok);
        RefreshSelection();
        // Never broaden an enabled action when a slower scan finishes.
        IncludeTemp.IsEnabled = await temp && !request.IsCancellationRequested && ready && Available(TempFiles).Any();
        RefreshSelection();
        Refresh.Content = "_Check again";
        if (!ready && !installing)
            Update(Selected, request.IsCancellationRequested ? "Scan stopped. Check again." : "Review unavailable. Check again.");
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
        RefreshSelection();
    }

    private void OpenTerminal(object sender, RoutedEventArgs e)
    {
        try
        {
            if (!ready || installing) return;
            using var terminal = Process.Start(Engine.Terminal(Selection().Select(item => item.Id))) ?? throw new InvalidOperationException();
            Close();
        }
        catch (Exception)
        {
            MessageBox.Show(this, "Could not start privr. Run the preview command in a terminal.", "privr");
        }
    }

    private void Dismiss(object sender, RoutedEventArgs e) => Close();
}
