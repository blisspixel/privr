#if DOCUMENTATION
using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Privr.Preview;

internal static partial class Engine
{
    internal static async Task<string> SampleCli(string fixture)
    {
        var start = Local("tidy", "--preview", "--files-only");
        Isolate(start, fixture);
        var (code, text) = await Run(start);
        if (code != 0 || text.Contains(fixture, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException();
        return text.TrimEnd();
    }
}

// Build only for the README. Never show the window or start a live scan.
public partial class ReviewWindow
{
    private static void Render(FrameworkElement surface, int width, int height, string name)
    {
        surface.Measure(new System.Windows.Size(width, height));
        surface.Arrange(new Rect(0, 0, width, height));
        surface.UpdateLayout();
        var bitmap = new RenderTargetBitmap(width * 2, height * 2, 192, 192, PixelFormats.Pbgra32);
        bitmap.Render(surface);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var output = File.Create(Path.Combine(AppContext.BaseDirectory, name + ".png"));
        encoder.Save(output);
    }

    internal async Task Capture()
    {
        ContentRendered -= StartOnce;
        var root = Directory.CreateTempSubdirectory("privr-docs-");
        try
        {
            void Sample(string dir, int mib)
            {
                var path = Path.Combine(root.CreateSubdirectory(dir).FullName, "sample.bin");
                using (var stream = File.Create(path)) stream.SetLength(mib * 1048576L);
                File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddDays(-10));
            }

            Sample(@"Google\Chrome\User Data\Default\Cache", 48);
            Sample(@".cargo\registry\cache", 24);
            Sample(@"Code\Cache", 16);
            Sample("D3DSCache", 8);
            Sample("Temp", 12);
            using var privacy = JsonDocument.Parse("""
                {"privacy":{"pass":20,"unknown":0,"not_checked":0,"error":0,"drift":2,"review":3},
                 "fixes":[{"id":"windows.advertising.id"},{"id":"windows.browser.edge.telemetry"}]}
                """);
            await Scan(async (section, token) => {
                Present(section, section == Section.Privacy ? privacy.RootElement :
                    await Engine.Read(section, token, root.FullName));
                return true;
            });
            if (!Review.IsEnabled || Available(Files).Count() != 4 || !IncludeTemp.IsEnabled)
                throw new InvalidDataException("Unexpected preview targets.");
            Accent.SelectedIndex = 3;
            Appearance.SelectedIndex = 1;
            Render(Surface, 870, 680, "desktop-light");
            Appearance.SelectedIndex = 2;
            Render(Surface, 870, 680, "desktop-dark");

            var terminal = new TextBlock
            {
                Foreground = Brushes.WhiteSmoke, FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                FontSize = 17, LineHeight = 25, TextWrapping = TextWrapping.NoWrap
            };
            terminal.Inlines.Add(new Run("> privr tidy --preview --files-only\n\n") { Foreground = Brushes.Turquoise });
            terminal.Inlines.Add(new Run(await Engine.SampleCli(root.FullName)));
            var frame = new Border { Child = terminal, Background = new SolidColorBrush(Color.FromRgb(21, 24, 32)),
                Padding = new Thickness(28, 22, 28, 22) };
            frame.Measure(new System.Windows.Size(double.PositiveInfinity, double.PositiveInfinity));
            Render(frame, (int)Math.Ceiling(frame.DesiredSize.Width) + 4, (int)Math.Ceiling(frame.DesiredSize.Height), "cli");
        }
        finally
        {
            root.Delete(true);
            Close();
        }
    }
}
#endif
