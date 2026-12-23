Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$fonts = Join-Path $root 'OpenAppPacker\src\OpenAppPacker\Assets\fonts\Inter-var.ttf'
$bytes = [System.IO.File]::ReadAllBytes($fonts)
$pfc = New-Object System.Drawing.Text.PrivateFontCollection
$h = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($bytes.Length)
[System.Runtime.InteropServices.Marshal]::Copy($bytes, 0, $h, $bytes.Length)
$pfc.AddMemoryFont($h, $bytes.Length) | Out-Null
[System.Runtime.InteropServices.Marshal]::FreeHGlobal($h)

function Fam([string]$name) { $pfc.Families | Where-Object { $_.Name -eq $name } | Select-Object -First 1 }

$rows = @(
  @{ label = "Segoe UI 9 regular (current)"; font = (New-Object System.Drawing.Font "Segoe UI", 9.0, ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Point)) },
  @{ label = "Segoe UI 9 bold";              font = (New-Object System.Drawing.Font "Segoe UI", 9.0, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Point)) },
  @{ label = "Inter 9 regular";              font = (New-Object System.Drawing.Font (Fam "Inter"), 9.0, ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Point)) },
  @{ label = "Inter 9 FontStyle.Bold";       font = (New-Object System.Drawing.Font (Fam "Inter"), 9.0, ([System.Drawing.FontStyle]::Bold), ([System.Drawing.GraphicsUnit]::Point)) },
  @{ label = "Inter SemiBold 9 regular";     font = (New-Object System.Drawing.Font (Fam "Inter SemiBold"), 9.0, ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Point)) },
  @{ label = "Inter Medium 9 regular";       font = (New-Object System.Drawing.Font (Fam "Inter Medium"), 9.0, ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Point)) },
  @{ label = "Inter 10.5 (Nav)";             font = (New-Object System.Drawing.Font (Fam "Inter"), 10.5, ([System.Drawing.FontStyle]::Regular), ([System.Drawing.GraphicsUnit]::Point)) }
)

$W = 900; $rowH = 46
$bmp = New-Object System.Drawing.Bitmap $W, ($rows.Count * $rowH)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.Clear([System.Drawing.Color]::White)
$g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
$y = 6
foreach ($r in $rows) {
  $g.DrawString($r.label, (New-Object System.Drawing.Font "Consolas", 7.0), [System.Drawing.Brushes]::Gray, 6, ($y + 2))
  $g.DrawString("Package Project  Files Registry  Build  Warning", $r.font, [System.Drawing.Brushes]::Black, 6, ($y + 16))
  $y += $rowH
}
$g.Dispose()
$bmp.Save((Join-Path $root 'tools\iconpack\sheets\font-compare.png'), [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
Write-Output "saved"
