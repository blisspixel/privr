# Open the packaged desktop preview without administrator rights and use it
# the way a screen reader and a keyboard do.
#
#   desktop_window.ps1 -Folder <unpacked privr-desktop folder> -Shots <folder>
#
# Checks the names and focus order Windows reports, never the app's own test.
param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Shots)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms, System.Drawing
$Folder = (Resolve-Path $Folder).Path
New-Item -ItemType Directory -Force $Shots | Out-Null
$ui = [System.Windows.Automation.AutomationElement]
$tree = [System.Windows.Automation.TreeScope]
function Check($condition, $message) {
    if (-not $condition) { throw "FAILED: $message" }
    "ok: $message"
}
function Named($root, $id) {
    $root.FindFirst($tree::Descendants, [System.Windows.Automation.PropertyCondition]::new($ui::AutomationIdProperty, $id))
}
# An old dump the window must offer along with old temporary files.
$dump = "$env:LOCALAPPDATA\CrashDumps\trial.exe.1.dmp"
New-Item -ItemType Directory -Force (Split-Path $dump) | Out-Null
Set-Content $dump 'synthetic'
(Get-Item $dump).LastWriteTime = (Get-Date).AddDays(-10)
$theme = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize'
foreach ($light in 1, 0) {
    $look = if ($light) { 'light' } else { 'dark' }
    Set-ItemProperty $theme AppsUseLightTheme $light -Type DWord
    # A basic-user token: the window refuses to run as administrator.
    runas.exe /trustlevel:0x20000 "$Folder\Privr.Preview.exe" | Out-Null
    $limit = (Get-Date).AddSeconds(60)
    $review = $null
    while ((Get-Date) -lt $limit -and -not ($review -and $review.Current.IsEnabled)) {
        Start-Sleep -Milliseconds 300
        $app = Get-Process Privr.Preview -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($app -and $app.MainWindowHandle -ne 0) {
            $window = $ui::FromHandle($app.MainWindowHandle)
            $review = Named $window 'Review'
        }
    }
    try {
        Check $review "$look window opens for a standard user"
        $status = Named $window 'Selected'
        "    status: $($status.Current.Name)"
        Check ($review.Current.IsEnabled -and $status.Current.Name -match 'selected$') "$look both scans finish and offer a review"
        $extra = Named $window 'IncludeTemp'
        while ((Get-Date) -lt $limit -and -not $extra.Current.IsEnabled) { Start-Sleep -Milliseconds 300 }
        $extra.GetCurrentPattern([System.Windows.Automation.TogglePattern]::Pattern).Toggle()
        Start-Sleep 1
        $words = @($window.FindAll($tree::Descendants, [System.Windows.Automation.Condition]::TrueCondition) | ForEach-Object { $_.Current.Name })
        Check ($words -match 'crash dumps' -notmatch '^Include') "$look old crash dumps are offered"
        $controls = $window.FindAll($tree::Descendants,
            [System.Windows.Automation.PropertyCondition]::new($ui::IsKeyboardFocusableProperty, $true))
        $silent = @($controls | Where-Object { -not $_.Current.Name -and $_.Current.ControlType.ProgrammaticName -ne 'ControlType.Pane' })
        foreach ($item in $silent) { "    unnamed: $($item.Current.ControlType.ProgrammaticName) $($item.Current.AutomationId)" }
        Check ($controls.Count -ge 4 -and -not $silent) "$look every one of $($controls.Count) controls has a spoken name"

        $null = (New-Object -ComObject WScript.Shell).AppActivate($app.Id)
        $window.SetFocus()
        $seen = [System.Collections.Generic.List[string]]::new()
        foreach ($step in 1..40) {
            [System.Windows.Forms.SendKeys]::SendWait('{TAB}')
            Start-Sleep -Milliseconds 60
            $now = $ui::FocusedElement
            if ($now.Current.ProcessId -ne $app.Id) { break }
            if (-not $seen.Contains($now.Current.Name)) { $seen.Add($now.Current.Name) }
        }
        "    Tab reaches: $($seen -join ' | ')"
        Check ($seen.Count -ge 4) "$look Tab moves through the controls"
        $box = $window.Current.BoundingRectangle
        $image = [System.Drawing.Bitmap]::new([int]$box.Width, [int]$box.Height)
        $canvas = [System.Drawing.Graphics]::FromImage($image)
        $canvas.CopyFromScreen([int]$box.X, [int]$box.Y, 0, 0, $image.Size)
        $image.Save((Join-Path (Resolve-Path $Shots) "$look.png"))
        $ground = $image.GetPixel([int]($box.Width / 2), 60).GetBrightness()
        Check (($ground -gt 0.5) -eq [bool]$light) "$look colors follow the system setting"
        $changes = @(Get-Process privr -ErrorAction SilentlyContinue)
        Check ($changes.Count -eq 0) "$look nothing is left running behind the window"
        $app.CloseMainWindow() | Out-Null
        Check $app.WaitForExit(10000) "$look window closes"
    }
    finally { Get-Process Privr.Preview -ErrorAction SilentlyContinue | Stop-Process }
}
'Desktop window trial passed.'
