param([Parameter(Mandatory=$true)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

function New-RoundedRectPath([single]$X,[single]$Y,[single]$W,[single]$H,[single]$R) {
    $p = [Drawing.Drawing2D.GraphicsPath]::new()
    $d = [single]($R * 2)
    $p.AddArc($X,$Y,$d,$d,[single]180,[single]90)
    $p.AddArc([single]($X+$W-$d),$Y,$d,$d,[single]270,[single]90)
    $p.AddArc([single]($X+$W-$d),[single]($Y+$H-$d),$d,$d,[single]0,[single]90)
    $p.AddArc($X,[single]($Y+$H-$d),$d,$d,[single]90,[single]90)
    $p.CloseFigure()
    return $p
}
function New-CloudPath {
    $p = [Drawing.Drawing2D.GraphicsPath]::new()
    $p.FillMode = [Drawing.Drawing2D.FillMode]::Winding
    $p.AddEllipse(58,112,84,72)
    $p.AddEllipse(90,66,112,112)
    $p.AddEllipse(148,104,78,78)
    $p.AddPath((New-RoundedRectPath 70 132 134 56 26),$false)
    return $p
}
function New-CloudIcon([int]$Size) {
    # Draw at 4x and downsample so 16/24/32 px icons stay crisp.
    $scale = 4
    $canvas = $Size * $scale
    $big = [Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($big)
    $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.Clear([Drawing.Color]::Transparent)
    $g.ScaleTransform([single]($canvas/256.0),[single]($canvas/256.0))

    # Windows 11 style blue squircle tile with soft top sheen and inner rim.
    $tile = New-RoundedRectPath 8 8 240 240 56
    $grad = [Drawing.Drawing2D.LinearGradientBrush]::new(
        [Drawing.PointF]::new(28,10),[Drawing.PointF]::new(226,248),
        [Drawing.Color]::FromArgb(255,92,194,255),[Drawing.Color]::FromArgb(255,8,78,158))
    $blend = [Drawing.Drawing2D.ColorBlend]::new(3)
    $blend.Colors = [Drawing.Color[]]@(
        [Drawing.Color]::FromArgb(255,100,203,255),
        [Drawing.Color]::FromArgb(255,32,134,230),
        [Drawing.Color]::FromArgb(255,8,70,146))
    $blend.Positions = [single[]]@(0.0,0.52,1.0)
    $grad.InterpolationColors = $blend
    $g.FillPath($grad,$tile)
    $sheen = [Drawing.Drawing2D.LinearGradientBrush]::new(
        [Drawing.PointF]::new(0,2),[Drawing.PointF]::new(0,256),
        [Drawing.Color]::FromArgb(76,255,255,255),[Drawing.Color]::FromArgb(0,255,255,255))
    $g.FillPath($sheen,$tile)
    $rim = [Drawing.Pen]::new([Drawing.Color]::FromArgb(58,255,255,255),3)
    $g.DrawPath($rim,$tile)

    $cloud = New-CloudPath
    $shadow = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(42,3,32,72))
    $g.TranslateTransform(0,6)
    $g.FillPath($shadow,$cloud)
    $g.ResetTransform()
    $g.ScaleTransform([single]($canvas/256.0),[single]($canvas/256.0))
    $white = [Drawing.Drawing2D.LinearGradientBrush]::new(
        [Drawing.PointF]::new(110,66),[Drawing.PointF]::new(170,214),
        [Drawing.Color]::FromArgb(255,255,255,255),[Drawing.Color]::FromArgb(255,225,242,255))
    $g.FillPath($white,$cloud)

    # Fluent green "synced" check badge, separated from the cloud by a white ring.
    $ring = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(255,255,255,255))
    $g.FillEllipse($ring,140,138,108,108)
    $green = [Drawing.Drawing2D.LinearGradientBrush]::new(
        [Drawing.PointF]::new(170,150),[Drawing.PointF]::new(226,244),
        [Drawing.Color]::FromArgb(255,52,190,108),[Drawing.Color]::FromArgb(255,13,116,62))
    $g.FillEllipse($green,148,146,92,92)
    $checkPen = [Drawing.Pen]::new([Drawing.Color]::White,15)
    $checkPen.StartCap = [Drawing.Drawing2D.LineCap]::Round
    $checkPen.EndCap = [Drawing.Drawing2D.LineCap]::Round
    $checkPen.LineJoin = [Drawing.Drawing2D.LineJoin]::Round
    $g.DrawLines($checkPen,[Drawing.PointF[]]@(
        [Drawing.PointF]::new(176,192),[Drawing.PointF]::new(190,206),[Drawing.PointF]::new(218,174)))

    $checkPen.Dispose();$green.Dispose();$ring.Dispose();$white.Dispose();$shadow.Dispose();$cloud.Dispose();$rim.Dispose();$sheen.Dispose();$grad.Dispose();$tile.Dispose();$g.Dispose()
    $bmp = [Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $tg = [Drawing.Graphics]::FromImage($bmp)
    $tg.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $tg.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $tg.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
    $tg.DrawImage($big,0,0,$Size,$Size)
    $tg.Dispose();$big.Dispose()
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
