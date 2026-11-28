param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

function New-CloudIcon([int]$Size) {
    $bmp = [Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([Drawing.Color]::Transparent)
    $g.ScaleTransform([single]($Size/256.0),[single]($Size/256.0))
    $path = [Drawing.Drawing2D.GraphicsPath]::new()
    $path.AddEllipse(14,99,116,109)
    $path.AddEllipse(57,37,147,166)
    $path.AddEllipse(142,97,100,111)
    $path.AddRectangle([Drawing.RectangleF]::new(66,145,128,63))
    $path.FillMode = [Drawing.Drawing2D.FillMode]::Winding
    $brush = [Drawing.Drawing2D.LinearGradientBrush]::new(
        [Drawing.PointF]::new(23,42),[Drawing.PointF]::new(220,218),
        [Drawing.Color]::FromArgb(255,94,178,247),[Drawing.Color]::FromArgb(255,16,94,185))
    $g.FillPath($brush,$path)
    $pen = [Drawing.Pen]::new([Drawing.Color]::White,13)
    $pen.StartCap = [Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [Drawing.Drawing2D.LineCap]::Round
    $g.DrawArc($pen,80,90,96,96,205,135)
    $g.DrawLines($pen,[Drawing.PointF[]]@([Drawing.PointF]::new(166,92),[Drawing.PointF]::new(174,118),[Drawing.PointF]::new(148,117)))
    $g.DrawArc($pen,80,90,96,96,25,135)
    $g.DrawLines($pen,[Drawing.PointF[]]@([Drawing.PointF]::new(89,181),[Drawing.PointF]::new(81,155),[Drawing.PointF]::new(107,156)))
    $pen.Dispose();$brush.Dispose();$path.Dispose();$g.Dispose()
    return $bmp
}
$sizes = @(16,24,32,48,64,128,256)
$images = @()
foreach ($size in $sizes) {
    $bitmap = New-CloudIcon $size
    $ms = [IO.MemoryStream]::new()
    $bitmap.Save($ms,[Drawing.Imaging.ImageFormat]::Png)
    $images += ,$ms.ToArray()
    $ms.Dispose();$bitmap.Dispose()
}
$stream = [IO.File]::Create((Join-Path $OutputDirectory 'cloudsync.ico'))
$writer = [IO.BinaryWriter]::new($stream)
try {
    $writer.Write([uint16]0);$writer.Write([uint16]1);$writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16*$sizes.Count
    for ($i=0; $i -lt $sizes.Count; $i++) {
        $n = [byte]($sizes[$i] % 256)
        $writer.Write($n);$writer.Write($n);$writer.Write([byte]0);$writer.Write([byte]0)
        $writer.Write([uint16]1);$writer.Write([uint16]32)
        $writer.Write([uint32]$images[$i].Length);$writer.Write([uint32]$offset)
        $offset += $images[$i].Length
    }
    foreach ($image in $images) { $writer.Write([byte[]]$image) }
} finally { $writer.Dispose();$stream.Dispose() }

function New-WizardImage([int]$Width,[int]$Height,[string]$Name,[bool]$Large) {
    $bmp = [Drawing.Bitmap]::new($Width,$Height,[Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.TextRenderingHint = [Drawing.Text.TextRenderingHint]::AntiAliasGridFit
    $bg = [Drawing.Drawing2D.LinearGradientBrush]::new([Drawing.Rectangle]::new(0,0,$Width,$Height),
        [Drawing.Color]::FromArgb(15,42,79),[Drawing.Color]::FromArgb(28,105,179),[single]60)
    $g.FillRectangle($bg,0,0,$Width,$Height)
    $glow = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(24,255,255,255))
    $g.FillEllipse($glow,[single](-$Width/2),[single](-$Height/5),[single]($Width*2),[single]($Width*2))
    $g.FillEllipse($glow,[single]($Width/3),[single]($Height/2),[single]($Width*2),[single]($Width*2))
    $icon = New-CloudIcon 256
    if ($Large) {
        $g.DrawImage($icon,36,72,92,92)
        $font = [Drawing.Font]::new('Segoe UI Semibold',17,[Drawing.FontStyle]::Regular,[Drawing.GraphicsUnit]::Pixel)
        $small = [Drawing.Font]::new('Segoe UI',11,[Drawing.FontStyle]::Regular,[Drawing.GraphicsUnit]::Pixel)
        $g.DrawString('CloudSync',$font,[Drawing.Brushes]::White,24,185)
        $g.DrawString('Your files.',$small,[Drawing.Brushes]::White,24,211)
        $g.DrawString('Where you work.',$small,[Drawing.Brushes]::White,24,225)
        $font.Dispose();$small.Dispose()
    } else {
        $g.DrawImage($icon,3,3,($Width-6),($Height-6))
    }
    $icon.Dispose();$glow.Dispose();$bg.Dispose();$g.Dispose()
    $bmp.Save((Join-Path $OutputDirectory $Name),[Drawing.Imaging.ImageFormat]::Bmp)
    $bmp.Dispose()
}
New-WizardImage 164 314 'wizard.bmp' $true
New-WizardImage 55 55 'wizard-small.bmp' $false

foreach ($size in 44,50,150) {
    $bitmap = New-CloudIcon $size
    try { $bitmap.Save((Join-Path $OutputDirectory "Logo$size.png"),[Drawing.Imaging.ImageFormat]::Png) }
    finally { $bitmap.Dispose() }
}
