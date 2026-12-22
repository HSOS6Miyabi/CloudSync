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
        [Drawing.Color]::FromArgb(255,51,151,226),
        [Drawing.Color]::FromArgb(255,29,112,185),
        [Drawing.Color]::FromArgb(255,15,55,95))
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

    # Neutral brand mark: a cloud with two opposing, rounded arrows. The app
    # glyph never implies that synchronization is already complete.
    $arrow=[Drawing.Pen]::new([Drawing.Color]::FromArgb(255,19,77,130),16)
    $arrow.StartCap=[Drawing.Drawing2D.LineCap]::Round
    $arrow.EndCap=[Drawing.Drawing2D.LineCap]::Round
    $arrow.LineJoin=[Drawing.Drawing2D.LineJoin]::Round
    $g.DrawLine($arrow,103,126,171,126)
    $g.DrawLines($arrow,[Drawing.PointF[]]@([Drawing.PointF]::new(150,105),[Drawing.PointF]::new(171,126),[Drawing.PointF]::new(150,147)))
    $g.DrawLine($arrow,174,164,106,164)
    $g.DrawLines($arrow,[Drawing.PointF[]]@([Drawing.PointF]::new(127,143),[Drawing.PointF]::new(106,164),[Drawing.PointF]::new(127,185)))
    $arrow.Dispose();$white.Dispose();$shadow.Dispose();$cloud.Dispose();$rim.Dispose();$sheen.Dispose();$grad.Dispose();$tile.Dispose();$g.Dispose()
    $bmp = [Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $tg = [Drawing.Graphics]::FromImage($bmp)
    $tg.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $tg.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $tg.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
    $tg.DrawImage($big,0,0,$Size,$Size)
    $tg.Dispose();$big.Dispose()
    return $bmp
}

function Pt([single]$x,[single]$y){[Drawing.PointF]::new($x,$y)}
function Pen([Drawing.Color]$Color,[single]$Width){
    $p=[Drawing.Pen]::new($Color,$Width)
    $p.StartCap=[Drawing.Drawing2D.LineCap]::Round;$p.EndCap=[Drawing.Drawing2D.LineCap]::Round;$p.LineJoin=[Drawing.Drawing2D.LineJoin]::Round
    return $p
}
function Round-Box([single]$x,[single]$y,[single]$w,[single]$h,[single]$r){
    $p=[Drawing.Drawing2D.GraphicsPath]::new();$d=2*$r
    $p.AddArc($x,$y,$d,$d,180,90);$p.AddArc(($x+$w-$d),$y,$d,$d,270,90);$p.AddArc(($x+$w-$d),($y+$h-$d),$d,$d,0,90);$p.AddArc($x,($y+$h-$d),$d,$d,90,90);$p.CloseFigure()
    return $p
}
function New-VerbIcon([int]$Size,[string]$Kind,[string]$Theme){
    $canvas=$Size*6
    $big=[Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g=[Drawing.Graphics]::FromImage($big);$g.Clear([Drawing.Color]::Transparent);$g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias;$g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.ScaleTransform([single]($canvas/256.0),[single]($canvas/256.0))
    $ink=if($Theme -eq 'dark'){[Drawing.Color]::FromArgb(236,237,239)}else{[Drawing.Color]::FromArgb(37,43,49)}
    $Style='A'
        $stroke=if($Style -eq 'A'){20}else{19}
        $pen=Pen $ink $stroke
        $fill=[Drawing.SolidBrush]::new($ink)
        try {
            switch($Kind){
                'exclude' {
                    if($Style -eq 'A'){$g.DrawEllipse($pen,52,52,152,152);$g.DrawLine($pen,90,128,166,128)}
                    else{$doc=Round-Box 57 44 142 172 19;try{$g.DrawPath($pen,$doc)}finally{$doc.Dispose()};$g.DrawLine($pen,88,133,168,133)}
                }
                'include' {
                    if($Style -eq 'A'){$g.DrawEllipse($pen,52,52,152,152)}
                    else{$doc=Round-Box 57 44 142 172 19;try{$g.DrawPath($pen,$doc)}finally{$doc.Dispose()}}
                    $g.DrawLine($pen,90,128,166,128);$g.DrawLine($pen,128,90,128,166)
                }
                'history' {
                    # Fluent history clock with an open arc and a rewind arrow.
                    if($Style -eq 'A'){$g.DrawArc($pen,54,54,148,148,208,295)}
                    else{$g.DrawArc($pen,56,52,148,148,198,315)}
                    $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 47 85),(Pt 47 131),(Pt 91 131)))
                    $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 126 84),(Pt 126 131),(Pt 158 151)))
                }
                'mount' {
                    $drive=Round-Box 43 135 170 72 16
                    try{$g.DrawPath($pen,$drive)}finally{$drive.Dispose()}
                    $g.FillEllipse($fill,66,158,18,18)
                    $g.DrawLine($pen,128,124,128,45)
                    $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 95 80),(Pt 128 47),(Pt 161 80)))
                }
                'unmount' {
                    if($Style -eq 'A'){
                        $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 53 146),(Pt 128 50),(Pt 203 146),(Pt 53 146)))
                    }else{$g.FillPolygon($fill,[Drawing.PointF[]]@((Pt 128 48),(Pt 206 149),(Pt 50 149)))}
                    $g.DrawLine($pen,54,191,202,191)
                }
                'open' {
                    $folder=[Drawing.Drawing2D.GraphicsPath]::new()
                    $folder.AddLines([Drawing.PointF[]]@((Pt 43 66),(Pt 104 66),(Pt 126 89),(Pt 209 89),(Pt 209 190),(Pt 43 190),(Pt 43 66)));$folder.CloseFigure()
                    if($Style -eq 'A'){
                        $g.DrawPath($pen,$folder)
                        $g.DrawLine($pen,87,140,170,140)
                        $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 145 112),(Pt 171 140),(Pt 145 168)))
                    }else{
                        $g.DrawPath($pen,$folder)
                        $front=[Drawing.Drawing2D.GraphicsPath]::new()
                        $front.AddLines([Drawing.PointF[]]@((Pt 57 130),(Pt 226 130),(Pt 204 188),(Pt 43 188),(Pt 57 130)));$front.CloseFigure()
                        $g.FillPath($fill,$front);$front.Dispose()
                    }
                    $folder.Dispose()
                }
                'pin' {
                    if($Style -eq 'A'){
                        $g.RotateTransform(-23,[Drawing.Drawing2D.MatrixOrder]::Prepend)
                        # Rotation around normalized centre via combined reset.
                        $g.ResetTransform();$g.ScaleTransform([single]($canvas/256.0),[single]($canvas/256.0))
                    }
                    $g.TranslateTransform(128,128);$g.RotateTransform(-26);$g.TranslateTransform(-128,-128)
                    $pin=[Drawing.Drawing2D.GraphicsPath]::new()
                    $pin.AddLines([Drawing.PointF[]]@((Pt 91 57),(Pt 165 57),(Pt 151 118),(Pt 181 147),(Pt 181 163),(Pt 75 163),(Pt 75 147),(Pt 105 118),(Pt 91 57)));$pin.CloseFigure()
                    if($Style -eq 'A'){$g.DrawPath($pen,$pin)}else{$g.FillPath($fill,$pin)}
                    $g.DrawLine($pen,128,164,128,213);$pin.Dispose()
                }
                default{throw 'Unknown Fluent glyph'}
            }
        }finally{$pen.Dispose();$fill.Dispose()}
    
    $g.Dispose()
    $bmp=[Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $tg=[Drawing.Graphics]::FromImage($bmp);$tg.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic;$tg.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $tg.DrawImage($big,0,0,$Size,$Size);$tg.Dispose();$big.Dispose()
    return $bmp
}

function StatePoint($x,$y){[Drawing.PointF]::new($x,$y)}
function StateColor($hex){[Drawing.ColorTranslator]::FromHtml($hex)}
function StateStroke($g,$color,$w,$points){
  $p=[Drawing.Pen]::new((StateColor $color),[single]$w);$p.StartCap=$p.EndCap=[Drawing.Drawing2D.LineCap]::Round;$p.LineJoin=[Drawing.Drawing2D.LineJoin]::Round
  try{$g.DrawLines($p,[Drawing.PointF[]]$points)}finally{$p.Dispose()}
}
function StateCircle($g,$color){
  $b=[Drawing.SolidBrush]::new((StateColor $color));try{$g.FillEllipse($b,1.5,1.5,17,17)}finally{$b.Dispose()}
}
function New-StateIcon([string]$State,[int]$Size){
  $c=$Size*5;$bmp=[Drawing.Bitmap]::new($c,$c,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g=[Drawing.Graphics]::FromImage($bmp);$g.Clear([Drawing.Color]::Transparent);$g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias;$g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.ScaleTransform([single]($c/20),[single]($c/20))
  switch($State){
    'excluded' {StateCircle $g '#6D7786';StateStroke $g '#FFFFFF' 2.2 @((StatePoint 6.1 10),(StatePoint 13.9 10))}
    'permanent-error' {StateCircle $g '#C42B39';StateStroke $g '#FFFFFF' 2 @((StatePoint 6.5 6.5),(StatePoint 13.5 13.5));StateStroke $g '#FFFFFF' 2 @((StatePoint 13.5 6.5),(StatePoint 6.5 13.5))}
    'conflict' {
      $b=[Drawing.SolidBrush]::new((StateColor '#FFC83D'));$p=[Drawing.Drawing2D.GraphicsPath]::new()
      try{$p.AddBezier((StatePoint 8.7 2.5),(StatePoint 9.3 1.4),(StatePoint 10.7 1.4),(StatePoint 11.3 2.5));$p.AddLine((StatePoint 11.3 2.5),(StatePoint 18.6 15.7));$p.AddBezier((StatePoint 18.6 15.7),(StatePoint 19.2 16.9),(StatePoint 18.4 18),(StatePoint 17 18));$p.AddLine((StatePoint 17 18),(StatePoint 3 18));$p.AddBezier((StatePoint 3 18),(StatePoint 1.6 18),(StatePoint 0.8 16.9),(StatePoint 1.4 15.7));$p.AddLine((StatePoint 1.4 15.7),(StatePoint 8.7 2.5));$p.CloseFigure();$g.FillPath($b,$p)}finally{$b.Dispose();$p.Dispose()}
      StateStroke $g '#342A12' 1.8 @((StatePoint 10 6.6),(StatePoint 10 11.3));$b=[Drawing.SolidBrush]::new((StateColor '#342A12'));$g.FillEllipse($b,9.05,13.2,1.9,1.9);$b.Dispose()
    }
    'retry' {StateCircle $g '#48687F';StateStroke $g '#FFFFFF' 1.7 @((StatePoint 10 5.6),(StatePoint 10 10.2),(StatePoint 13 12.3))}
    'syncing' {StateCircle $g '#1673BB';StateStroke $g '#FFFFFF' 1.7 @((StatePoint 5.4 9),(StatePoint 9.8 4.8),(StatePoint 9.8 8));StateStroke $g '#FFFFFF' 1.7 @((StatePoint 14.6 11),(StatePoint 10.2 15.2),(StatePoint 10.2 12))}
    'paused' {StateCircle $g '#6D7786';StateStroke $g '#FFFFFF' 2.2 @((StatePoint 7.2 6.1),(StatePoint 7.2 13.9));StateStroke $g '#FFFFFF' 2.2 @((StatePoint 12.8 6.1),(StatePoint 12.8 13.9))}
    'synced' {StateCircle $g '#16764C';StateStroke $g '#FFFFFF' 2 @((StatePoint 5.9 10),(StatePoint 8.9 13),(StatePoint 14 7.5))}
    'offline' {StateCircle $g '#6D7786';StateStroke $g '#FFFFFF' 2.1 @((StatePoint 6.8 13.2),(StatePoint 13.2 6.8))}
    default {throw 'unknown state'}
  }
  $g.Dispose()
  $r=[Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $t=[Drawing.Graphics]::FromImage($r);$t.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic;$t.DrawImage($bmp,0,0,$Size,$Size);$t.Dispose();$bmp.Dispose();return $r
}

function Write-IconSet([string]$Name,[string]$Kind) {
    $sizes=@(16,20,24,32,48,64,128,256)
    $images=@()
    foreach($size in $sizes){
        $bitmap=if($Kind -eq 'app'){New-CloudIcon $size}elseif($Kind.StartsWith('state:')){New-StateIcon $Kind.Substring(6) $size}else{$verb=$Kind.Split(':');New-VerbIcon $size $verb[0] $verb[1]}
        $ms=[IO.MemoryStream]::new()
        try{$bitmap.Save($ms,[Drawing.Imaging.ImageFormat]::Png);$images+=,$ms.ToArray()}finally{$ms.Dispose();$bitmap.Dispose()}
    }
    $stream=[IO.File]::Create((Join-Path $OutputDirectory $Name))
    $writer=[IO.BinaryWriter]::new($stream)
    try{
        $writer.Write([uint16]0);$writer.Write([uint16]1);$writer.Write([uint16]$sizes.Count)
        $offset=6+16*$sizes.Count
        for($i=0;$i -lt $sizes.Count;$i++){
            $n=[byte]($sizes[$i]%256)
            $writer.Write($n);$writer.Write($n);$writer.Write([byte]0);$writer.Write([byte]0)
            $writer.Write([uint16]1);$writer.Write([uint16]32)
            $writer.Write([uint32]$images[$i].Length);$writer.Write([uint32]$offset)
            $offset+=$images[$i].Length
        }
        foreach($image in $images){$writer.Write([byte[]]$image)}
    }finally{$writer.Dispose();$stream.Dispose()}
}
Write-IconSet 'cloudsync.ico' 'app'
foreach($kind in @('exclude','include','history','mount','unmount','open','pin')){
    foreach($theme in @('light','dark')){
        Write-IconSet "verb-$kind-$theme.ico" "$($kind):$theme"
    }
}

foreach($state in @('excluded','permanent-error','conflict','retry','syncing','paused','synced','offline')){
    Write-IconSet "state-$state.ico" "state:$state"
}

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
