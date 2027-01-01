using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Controls;

namespace Privr.Preview;

internal static partial class Engine
{
    internal sealed record Offer(string Installed, string Latest, bool Available, bool Published);

    private static string ReleaseVersion(string? text)
    {
        if (!Version.TryParse(text, out var value) || value.Build < 0 || value.Revision >= 0 ||
            value.ToString(3) != text) throw new InvalidDataException();
        return text;
    }

    private static ProcessStartInfo Local(params string[] args)
    {
        var start = new ProcessStartInfo(Exe)
        {
            WorkingDirectory = AppContext.BaseDirectory,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            CreateNoWindow = true
        };
        foreach (var arg in args) start.ArgumentList.Add(arg);
        return start;
    }

    private static async Task<(int Code, string Text)> Run(ProcessStartInfo start)
    {
        using var process = Process.Start(start) ?? throw new InvalidOperationException();
        process.StandardInput.Close();
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        await Task.WhenAll(output, error);
        if ((await error).Length != 0) throw new InvalidDataException();
        return (process.ExitCode, await output);
    }

    internal static async Task<string> Installed()
    {
        var (code, text) = await Run(Local("--version"));
        if (code != 0 || !text.StartsWith("privr ", StringComparison.Ordinal)) throw new InvalidDataException();
        return ReleaseVersion(text[6..].TrimEnd());
    }

    internal static DateTime Updated => File.GetLastWriteTime(Exe);

    private static ProcessStartInfo Updater(string? reviewed) => reviewed == null
        ? Local("update", "--check", "--no-input", "--format", "json")
        : Local("update", "--expect-release", ReleaseVersion(reviewed), "--yes", "--no-input", "--format", "json");

    private static Offer ParseRelease(int code, string json, string? reviewed)
    {
        using var doc = JsonDocument.Parse(json);
        var obj = doc.RootElement;
        if (obj.GetProperty("schema").GetInt32() != 1 || obj.GetProperty("mode").GetString() != "release")
            throw new InvalidDataException();
        var offer = new Offer(ReleaseVersion(obj.GetProperty("installed_version").GetString()),
            ReleaseVersion(obj.GetProperty("latest_version").GetString()),
            obj.GetProperty("update_available").GetBoolean(), obj.GetProperty("archive_published").GetBoolean());
        if (offer.Available != (Version.Parse(offer.Latest) > Version.Parse(offer.Installed)))
            throw new InvalidDataException();
        string? result = obj.GetProperty("result").GetString();
        if (reviewed == null)
        {
            if (result != "checked" || code != (offer.Available ? 1 : 0)) throw new InvalidDataException();
        }
        else if (code != 0 || result != "installed" || offer.Latest != reviewed || !offer.Available || !offer.Published)
            throw new InvalidDataException();
        return offer;
    }

    internal static async Task<Offer> UpdateCli(string? reviewed)
    {
        var (code, text) = await Run(Updater(reviewed));
        var offer = ParseRelease(code, text, reviewed);
        if (await Installed() != (reviewed ?? offer.Installed)) throw new InvalidDataException();
        return offer;
    }

    internal static async Task TestUpdates()
    {
        const string data = """{"schema":1,"mode":"release","installed_version":"0.1.0","latest_version":"0.2.0","update_available":true,"archive_published":true,"result":"checked"}""";
        if (!ParseRelease(1, data, null).Available || Updater(null).ArgumentList.Contains("--yes") ||
            !Updater("0.2.0").ArgumentList.SequenceEqual(new[] { "update", "--expect-release", "0.2.0", "--yes", "--no-input", "--format", "json" }))
            throw new InvalidOperationException();
        var done = data.Replace("checked", "installed");
        ParseRelease(0, done, "0.2.0");
        foreach (var invalid in new[] { data, done.Replace("release", "source"), done.Replace("0.2.0", "0.3.0"),
            done.Replace("0.2.0", "--yes"), done.Replace("true", "false") })
        {
            try { ParseRelease(0, invalid, "0.2.0"); throw new InvalidOperationException(); }
            catch (InvalidDataException) { }
        }
        await Installed();
    }
}

public partial class ReviewWindow
{
    private string? reviewed;
    private ResourceDictionary? appearanceOverride;

    private void OpenSettings(object sender, RoutedEventArgs e)
    {
        Settings.Visibility = Visibility.Visible;
        Settings.IsExpanded = !Settings.IsExpanded;
        Settings.BringIntoView();
        Settings.Focus();
    }

    private async void SettingsExpanded(object sender, RoutedEventArgs e)
    {
        string build = typeof(App).Assembly.GetName().Version!.ToString(3);
        try { BuildInfo.Text = $"Desktop preview {build}   /   CLI {await Engine.Installed()}   /   File updated {Engine.Updated:d}"; }
        catch { BuildInfo.Text = $"Desktop preview {build}. Matching CLI unavailable."; }
    }

    private void StyleChanged(object sender, RoutedEventArgs e)
    {
        if (!IsInitialized) return;
        if (appearanceOverride != null)
        {
            Resources.MergedDictionaries.Remove(appearanceOverride);
            appearanceOverride = null;
        }
        if (Appearance.SelectedIndex > 0 && !SystemParameters.HighContrast)
        {
            var variant = Appearance.SelectedIndex == 1 ? "Light" : "Dark";
            appearanceOverride = new ResourceDictionary
            {
                Source = new Uri($"/PresentationFramework.Fluent;component/Themes/Fluent.{variant}.xaml", UriKind.Relative)
            };
            Resources.MergedDictionaries.Add(appearanceOverride);
        }
        ApplyColors();
    }

    // The operating system owns contrast and theme changes. The accent
    // choice is in memory only and does not alter system preferences.
    private void ApplyColors()
    {
        if (SystemParameters.HighContrast)
        {
            Resources["Paper"] = Resources["Card"] = SystemColors.WindowBrush;
            Resources["Ink"] = Resources["Soft"] = Resources["Edge"] = SystemColors.WindowTextBrush;
            Resources["Action"] = Logo.Stroke = SystemColors.HighlightBrush;
            Resources["ActionText"] = SystemColors.HighlightTextBrush;
            return;
        }

        bool dark = Appearance.SelectedIndex == 2 || (Appearance.SelectedIndex == 0 && SystemIsDark());
        static SolidColorBrush Brush(string rgb) =>
            new((Color)ColorConverter.ConvertFromString(rgb));
        Resources["Paper"] = Brush(dark ? "#191B1F" : "#F7F8FA");
        Resources["Card"] = Brush(dark ? "#23262B" : "#FFFFFF");
        Resources["Edge"] = Brush(dark ? "#3D4149" : "#DDE1E6");
        Resources["Ink"] = Brush(dark ? "#F6F7F8" : "#151820");
        Resources["Soft"] = Brush(dark ? "#C3C9D2" : "#515965");
        var accent = Accent.SelectedIndex switch
        {
            1 => Brush(dark ? "#EDF0F4" : "#222733"),
            2 => Brush(dark ? "#A7C7FF" : "#245BC3"),
            3 => Brush(dark ? "#72E0CB" : "#006C60"),
            4 => Brush(dark ? "#D6B3FF" : "#7441AF"),
            _ => dark ? SystemColors.AccentColorLight2Brush : SystemColors.AccentColorDark1Brush
        };
        Resources["Action"] = Logo.Stroke = accent;
        Resources["ActionText"] = ButtonText(accent.Color);
    }

    // The same per-user value Windows applications follow. The window background
    // cannot answer this: it is not themed yet when the window is created.
    private static bool SystemIsDark() => Microsoft.Win32.Registry.GetValue(
        @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "AppsUseLightTheme", 1) is 0;

    private static SolidColorBrush ButtonText(Color background)
    {
        static double Linear(byte component)
        {
            double v = component / 255d;
            return v <= 0.04045 ? v / 12.92 : Math.Pow((v + 0.055) / 1.055, 2.4);
        }
        double luminance = 0.2126 * Linear(background.R) + 0.7152 * Linear(background.G) + 0.0722 * Linear(background.B);
        return luminance > 0.179 ? Brushes.Black : Brushes.White;
    }

    private void LayoutChanged(object sender, SizeChangedEventArgs e)
    {
        if (!IsInitialized) return;
        bool wide = e.NewSize.Width >= 720;
        Grid.SetColumn(CleanupCard, wide ? 1 : 0);
        Grid.SetRow(CleanupCard, wide ? 0 : 1);
        Grid.SetColumnSpan(PrivacyCard, wide ? 1 : 2);
        Grid.SetColumnSpan(CleanupCard, wide ? 1 : 2);
        PrivacyCard.Margin = wide ? new Thickness(0, 0, 7, 0) : new Thickness(0);
        CleanupCard.Margin = wide ? new Thickness(7, 0, 0, 0) : new Thickness(0, 12, 0, 0);
        Artwork.Visibility = e.NewSize.Width >= 505 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void UpdateClicked(object sender, RoutedEventArgs e)
    {
        string? offer = reviewed;
        reviewed = null;
        CheckUpdate.IsEnabled = false;
        installing = offer != null;
        try
        {
            if (installing)
            {
                Refresh.IsEnabled = false;
                RefreshSelection();
                active?.Cancel();
                while (active != null) await Task.Delay(50);
            }
            Update(UpdateStatus, installing ? "Verifying and installing..." : "Checking GitHub releases...");
            var result = await Engine.UpdateCli(offer);
            if (installing)
            {
                BuildInfo.Text = $"CLI {result.Latest}   /   File updated {Engine.Updated:d}";
                Update(UpdateStatus, $"Installed CLI {result.Latest}. Check again to refresh the review.");
            }
            else if (!result.Available) Update(UpdateStatus, $"CLI {result.Installed} is up to date.");
            else if (!result.Published) Update(UpdateStatus, "The archive or checksums are not available yet.");
            else
            {
                reviewed = result.Latest;
                Update(UpdateStatus, $"CLI {result.Latest} available. Installation verifies the checksum and replaces CLI {result.Installed}.");
            }
        }
        catch
        {
            Update(UpdateStatus, installing ? "Installation unconfirmed. Check again before retrying." :
                "Could not check GitHub releases. Check your connection and CLI installation.");
        }
        finally
        {
            if (installing)
            {
                ready = false;
                installing = false;
                Refresh.IsEnabled = true;
                RefreshSelection();
                Update(Selected, "Check again before reviewing changes.");
            }
            CheckUpdate.Content = reviewed == null ? "Check for _updates" : $"_Install CLI {reviewed}";
            CheckUpdate.IsEnabled = true;
        }
    }
}
