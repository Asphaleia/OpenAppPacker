Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Probe-Font([string]$path) {
  Write-Output "=== $path"
  if (-not (Test-Path $path)) { Write-Output "  missing"; return }
  $bytes = [System.IO.File]::ReadAllBytes($path)
  $pfc = New-Object System.Drawing.Text.PrivateFontCollection
  # real load via pinned memory
  $h = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($bytes.Length)
  [System.Runtime.InteropServices.Marshal]::Copy($bytes, 0, $h, $bytes.Length)
  try { $pfc.AddMemoryFont($h, $bytes.Length) } catch { Write-Output ("  AddMemoryFont failed: " + $_.Exception.Message) }
  finally { [System.Runtime.InteropServices.Marshal]::FreeHGlobal($h) }

  Write-Output ("  families: " + $pfc.Families.Count)
  foreach ($f in $pfc.Families) {
    Write-Output ("  family: '" + $f.Name + "' regular=" + $f.IsStyleAvailable([System.Drawing.FontStyle]::Regular) + " bold=" + $f.IsStyleAvailable([System.Drawing.FontStyle]::Bold))
    foreach ($style in @([System.Drawing.FontStyle]::Regular, [System.Drawing.FontStyle]::Bold)) {
      $font = New-Object System.Drawing.Font($f, 9.0, $style, [System.Drawing.GraphicsUnit]::Point)
      $bmp = New-Object System.Drawing.Bitmap 600, 40
      $g = [System.Drawing.Graphics]::FromImage($bmp)
      $g.TextRenderingHint = [System.Drawing.Text.TextRenderingHint]::ClearTypeGridFit
      $w = $g.MeasureString("Hamburger 0123 The quick brown fox", $font)
      $g.Dispose(); $bmp.Dispose()
      Write-Output ("    " + $style + " 9pt width=" + [math]::Round($w.Width,2) + " height=" + [math]::Round($w.Height,2) + " gdiName=" + $font.FontFamily.Name)
      $font.Dispose()
    }
  }
}

Probe-Font (Join-Path $root 'OpenAppPacker\src\OpenAppPacker\Assets\fonts\Inter-var.ttf')
