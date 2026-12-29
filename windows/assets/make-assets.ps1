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
    $p.AddBezier(7.4,18.25,3.05,18.25,2.9,12,7.45,11.25)
    $p.AddBezier(7.45,11.25,8.25,5.55,15.2,4.85,16.65,10.85)
    $p.AddBezier(16.65,10.85,21,10.95,21.25,18.25,16.9,18.25)
    $p.AddLine([single]16.9,[single]18.25,[single]7.4,[single]18.25)
    $p.CloseFigure()
    return $p
}
$script:CloudIconBitmapCache = @{}
function Get-CloudIconSourceBitmap([string]$Kind) {
    if ($script:CloudIconBitmapCache.ContainsKey($Kind)) {
        return $script:CloudIconBitmapCache[$Kind]
    }
    $primary = if ($Kind -eq 'small') { Join-Path $PSScriptRoot 'cloudsync-icon-small.png' } else { Join-Path $PSScriptRoot 'cloudsync-icon-master.png' }
    $fallback = if ($Kind -eq 'small') { Join-Path $PSScriptRoot 'cloudsync-icon-master.png' } else { Join-Path $PSScriptRoot 'cloudsync-icon-small.png' }
    $srcPath = if (Test-Path $primary) { $primary } elseif (Test-Path $fallback) { $fallback } else { $null }
    if ($null -eq $srcPath) {
        $script:CloudIconBitmapCache[$Kind] = $null
        return $null
    }
    $bytes = [IO.File]::ReadAllBytes($srcPath)
    $ms = [IO.MemoryStream]::new($bytes)
    $img = $null
    try {
        $img = [Drawing.Image]::FromStream($ms)
        $copy = [Drawing.Bitmap]::new($img.Width, $img.Height, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $cg = [Drawing.Graphics]::FromImage($copy)
        try {
            $cg.CompositingMode = [Drawing.Drawing2D.CompositingMode]::SourceCopy
            $cg.DrawImage($img, 0, 0, $img.Width, $img.Height)
        } finally { $cg.Dispose() }
        $script:CloudIconBitmapCache[$Kind] = $copy
        return $copy
    } finally {
        if ($null -ne $img) { $img.Dispose() }
        $ms.Dispose()
    }
}
function Draw-BitmapTileFlip([Drawing.Graphics]$Graphics,[Drawing.Bitmap]$Source,[single]$X,[single]$Y,[single]$Width,[single]$Height) {
    $ia = [Drawing.Imaging.ImageAttributes]::new()
    try {
        $ia.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY)
        $destPts = [Drawing.PointF[]]@(
            [Drawing.PointF]::new($X, $Y),
            [Drawing.PointF]::new(($X + $Width), $Y),
            [Drawing.PointF]::new($X, ($Y + $Height))
        )
        $srcRect = [Drawing.RectangleF]::new(0, 0, [single]$Source.Width, [single]$Source.Height)
        $Graphics.DrawImage($Source, $destPts, $srcRect, [Drawing.GraphicsUnit]::Pixel, $ia)
    } finally {
        $ia.Dispose()
    }
}
function New-CloudIcon([int]$Size) {
    $srcKind = if ($Size -le 24) { 'small' } else { 'master' }
    $src = Get-CloudIconSourceBitmap $srcKind
    if ($null -ne $src) {
        $bmp = [Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $tg = [Drawing.Graphics]::FromImage($bmp)
        $ia = [Drawing.Imaging.ImageAttributes]::new()
        try {
            $tg.Clear([Drawing.Color]::Transparent)
            $tg.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::HighQuality
            $tg.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $tg.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
            $tg.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
            $ia.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY)
            $tg.DrawImage($src, [Drawing.Rectangle]::new(0,0,$Size,$Size), 0, 0, $src.Width, $src.Height, [Drawing.GraphicsUnit]::Pixel, $ia)
        } finally {
            $ia.Dispose()
            $tg.Dispose()
        }
        return $bmp
    }
    # Procedural fallback when Fluent master PNG assets are absent.
    $canvas = $Size * 6
    $big = [Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($big)
    $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.Clear([Drawing.Color]::Transparent)
    $g.ScaleTransform([single]($canvas/24.0),[single]($canvas/24.0))

    $blue = [Drawing.Color]::FromArgb(36,122,187)
    $tile = New-RoundedRectPath 0.9 0.9 22.2 22.2 5.8
    $tileFill = [Drawing.SolidBrush]::new($blue)
    $cloud = New-CloudPath
    $stroke = if($Size -le 20){1.95}else{1.4}
    $mark = Pen $blue $stroke
    try {
        $g.FillPath($tileFill,$tile)
        $g.FillPath([Drawing.Brushes]::White,$cloud)
        # Brand only: never a status/check glyph.
        if($Size -le 20){
            $curve=[Drawing.Drawing2D.GraphicsPath]::new()
            try {
                $curve.AddBezier(8.25,15.8,8.25,13.6,9.55,12.9,11.1,12.9)
                $curve.AddLine([single]11.1,[single]12.9,[single]15.4,[single]12.9)
                $g.DrawPath($mark,$curve)
            }finally{$curve.Dispose()}
            $g.DrawLines($mark,[Drawing.PointF[]]@((Pt 13.25 10.75),(Pt 15.4 12.9),(Pt 13.25 15.05)))
        }else{
            $g.DrawLine($mark,[single]8.1,[single]11.3,[single]15.3,[single]11.3)
            $g.DrawLines($mark,[Drawing.PointF[]]@((Pt 13 9.15),(Pt 15.35 11.3),(Pt 13 13)))
            $g.DrawLine($mark,[single]15.9,[single]15.55,[single]8.7,[single]15.55)
            $g.DrawLines($mark,[Drawing.PointF[]]@((Pt 10.7 13.75),(Pt 8.65 15.55),(Pt 10.7 17.3)))
        }
    }finally{$mark.Dispose();$cloud.Dispose();$tileFill.Dispose();$tile.Dispose();$g.Dispose()}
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
# Shared by light and dark Explorer rows. Keep scope quieter than the
# processor glyphs and reserve vivid status colors for system feedback.
$ExplorerInk = @{
    include  = '#717D90'
    excluded = '#88817E'
    crypt    = '#8571A6'
    compress = '#54878A'
    pack     = '#997958'
    preview  = '#A06D8C'
}

function New-VerbIcon([int]$Size,[string]$Kind,[string]$Theme){
    $canvas=$Size*6
    $big=[Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g=[Drawing.Graphics]::FromImage($big);$g.Clear([Drawing.Color]::Transparent);$g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias;$g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.ScaleTransform([single]($canvas/256.0),[single]($canvas/256.0))
    $ink=if($Theme -eq 'dark'){[Drawing.Color]::FromArgb(236,237,239)}else{[Drawing.Color]::FromArgb(37,43,49)}
    # Resource 202 also supplies the included-in-sync badge.
    if($Kind -eq 'include' -and $Theme -eq 'light'){
        $ink=[Drawing.ColorTranslator]::FromHtml($ExplorerInk.include)
    }
    $Style='A'
        $stroke=if($Size -le 20){2.15*256/24}elseif($Style -eq 'A'){20}else{19}
        if($Kind -in @('include','exclude')){
            $g.ResetTransform()
            $edge=52-$stroke/2
            Set-ExplorerBounds $g $canvas $edge $edge (152+$stroke) (152+$stroke)
        }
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
                {$_ -eq 'mount' -or $_ -eq 'unmount'} {
                    # Use the same drive outline; opposing arrows distinguish the commands.
                    $g.ResetTransform()
                    $g.ScaleTransform([single]($canvas/24.0),[single]($canvas/24.0))
                    $pairStroke=if($Size -le 20){2.15}else{1.85}
                    $pairPen=Pen $ink $pairStroke
                    $drive=Round-Box 4.3 13.4 15.4 6 1.4
                    try {
                        $g.DrawPath($pairPen,$drive)
                        $g.FillEllipse($fill,[single]7,[single]15.72,[single]1.4,[single]1.4)
                        if($Kind -eq 'mount'){
                            $g.DrawLine($pairPen,[single]12,[single]10.35,[single]12,[single]4.1)
                            $g.DrawLines($pairPen,[Drawing.PointF[]]@((Pt 8.85 7.12),(Pt 12 4.1),(Pt 15.15 7.12)))
                        }else{
                            $g.DrawLine($pairPen,[single]12,[single]4.05,[single]12,[single]10.3)
                            $g.DrawLines($pairPen,[Drawing.PointF[]]@((Pt 8.85 7.28),(Pt 12 10.3),(Pt 15.15 7.28)))
                        }
                    }finally{$drive.Dispose();$pairPen.Dispose()}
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
                'preprocessor' {
                    $g.ResetTransform()
                    $g.ScaleTransform([single]($canvas/24.0),[single]($canvas/24.0))
                    $pStroke=if($Size -le 20){2.15}else{1.85}
                    $pPen=Pen $ink $pStroke
                    try {
                        $g.DrawLine($pPen,[single]4.2,[single]7,[single]19.8,[single]7)
                        $g.FillEllipse($fill,[single]8.2,[single]4.8,[single]4.4,[single]4.4)
                        $g.DrawLine($pPen,[single]4.2,[single]12,[single]19.8,[single]12)
                        $g.FillEllipse($fill,[single]13.2,[single]9.8,[single]4.4,[single]4.4)
                        $g.DrawLine($pPen,[single]4.2,[single]17,[single]19.8,[single]17)
                        $g.FillEllipse($fill,[single]6.8,[single]14.8,[single]4.4,[single]4.4)
                    } finally { $pPen.Dispose() }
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
  $validStates = @('excluded','permanent-error','conflict','retry','syncing','paused','synced','offline')
  if ($State -notin $validStates) { throw 'unknown state' }

  $super = if ($Size -le 48) { 6 } elseif ($Size -le 128) { 4 } else { 2 }
  $c = $Size * $super
  $bmp = [Drawing.Bitmap]::new($c,$c,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [Drawing.Graphics]::FromImage($bmp)
  $g.Clear([Drawing.Color]::Transparent)
  $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality

  # Layer 1: Fluent CloudSync silhouette scaled cleanly to ~88% shifted slightly upper-left.
  $cloudSrcKind = if ($Size -le 32) { 'small' } else { 'master' }
  $cloudSrc = Get-CloudIconSourceBitmap $cloudSrcKind
  $cloudOwned = $false
  if ($null -eq $cloudSrc) {
      $cloudSrc = New-CloudIcon ([Math]::Max(64, $Size))
      $cloudOwned = $true
  }
  try {
      $cloudDim = [single]($c * 0.88)
      $cloudX = [single]($c * 0.01)
      $cloudY = [single](-$c * 0.02)
      Draw-BitmapTileFlip $g $cloudSrc $cloudX $cloudY $cloudDim $cloudDim
  } finally {
      if ($cloudOwned -and $null -ne $cloudSrc) { $cloudSrc.Dispose() }
  }

  # Layer 2: Crisp high-contrast circular status badge in bottom-right corner (24-unit coordinate space).
  $g.ScaleTransform([single]($c/24.0),[single]($c/24.0))
  $isSmall = ($Size -le 20)
  $cx = [single]$(if ($isSmall) { 17.35 } else { 17.75 })
  $cy = [single]$(if ($isSmall) { 17.35 } else { 17.75 })
  $rOuter = [single]$(if ($isSmall) { 6.35 } else { 5.95 })
  $rRing  = [single]$(if ($isSmall) { 5.95 } else { 5.60 })
  $rFill  = [single]$(if ($isSmall) { 5.00 } else { 4.70 })

  $badgeHex = switch ($State) {
      'synced'          { '#13894E' }
      'syncing'         { '#0067C0' }
      'paused'          { '#D97706' }
      'conflict'        { '#EA580C' }
      'retry'           { '#E07000' }
      'permanent-error' { '#C42B1C' }
      'excluded'        { '#64748B' }
      'offline'         { '#576577' }
  }

  $shadowBrush = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(72, 7, 25, 52))
  $ringBrush   = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(255, 255, 255, 255))
  $fillBrush   = [Drawing.SolidBrush]::new((StateColor $badgeHex))
  $glyphBrush  = [Drawing.SolidBrush]::new([Drawing.Color]::White)
  try {
      # Subtle dark separation halo + crisp white knockout ring + vibrant semantic fill.
      $g.FillEllipse($shadowBrush, ($cx - $rOuter), ($cy - $rOuter), ($rOuter * 2), ($rOuter * 2))
      $g.FillEllipse($ringBrush,   ($cx - $rRing),  ($cy - $rRing),  ($rRing * 2),  ($rRing * 2))
      $g.FillEllipse($fillBrush,   ($cx - $rFill),  ($cy - $rFill),  ($rFill * 2),  ($rFill * 2))

      $r = $rFill
      $sw = [single]$(if ($isSmall) { $r * 0.35 } else { $r * 0.32 })
      switch ($State) {
          'synced' {
              StateStroke $g '#FFFFFF' $sw @(
                  (StatePoint ($cx - 0.45 * $r) ($cy + 0.03 * $r)),
                  (StatePoint ($cx - 0.11 * $r) ($cy + 0.37 * $r)),
                  (StatePoint ($cx + 0.48 * $r) ($cy - 0.31 * $r))
              )
          }
          'syncing' {
              $arcSw = [single]$(if ($isSmall) { $r * 0.26 } else { $r * 0.26 })
              $arcR = [single]$(if ($isSmall) { $r * 0.54 } else { $r * 0.50 })
              $sweep = [single]$(if ($isSmall) { 114 } else { 128 })
              $arcPen = [Drawing.Pen]::new([Drawing.Color]::White, $arcSw)
              $arcPen.StartCap = [Drawing.Drawing2D.LineCap]::Round
              $arcPen.EndCap = [Drawing.Drawing2D.LineCap]::Round
              $arcPen.LineJoin = [Drawing.Drawing2D.LineJoin]::Round
              try {
                  $rect = [Drawing.RectangleF]::new(($cx - $arcR), ($cy - $arcR), ($arcR * 2), ($arcR * 2))
                  # Upper clockwise arc + crisp arrowhead at upper-right
                  $g.DrawArc($arcPen, $rect, [single]212, $sweep)
                  $g.DrawLines($arcPen, [Drawing.PointF[]]@(
                      (StatePoint ($cx + 0.22 * $r) ($cy - 0.20 * $r)),
                      (StatePoint ($cx + 0.48 * $r) ($cy - 0.21 * $r)),
                      (StatePoint ($cx + 0.49 * $r) ($cy - 0.48 * $r))
                  ))
                  # Lower clockwise arc + crisp arrowhead at lower-left
                  $g.DrawArc($arcPen, $rect, [single]32, $sweep)
                  $g.DrawLines($arcPen, [Drawing.PointF[]]@(
                      (StatePoint ($cx - 0.22 * $r) ($cy + 0.20 * $r)),
                      (StatePoint ($cx - 0.48 * $r) ($cy + 0.21 * $r)),
                      (StatePoint ($cx - 0.49 * $r) ($cy + 0.48 * $r))
                  ))
              } finally { $arcPen.Dispose() }
          }
          'paused' {
              $barSw = [single]$(if ($isSmall) { $r * 0.34 } else { $r * 0.31 })
              $dx = [single]($r * 0.27)
              $dy = [single]($r * 0.36)
              StateStroke $g '#FFFFFF' $barSw @((StatePoint ($cx - $dx) ($cy - $dy)), (StatePoint ($cx - $dx) ($cy + $dy)))
              StateStroke $g '#FFFFFF' $barSw @((StatePoint ($cx + $dx) ($cy - $dy)), (StatePoint ($cx + $dx) ($cy + $dy)))
          }
          {$_ -eq 'conflict' -or $_ -eq 'retry'} {
              $exSw = [single]$(if ($isSmall) { $r * 0.34 } else { $r * 0.31 })
              StateStroke $g '#FFFFFF' $exSw @((StatePoint $cx ($cy - 0.43 * $r)), (StatePoint $cx ($cy + 0.05 * $r)))
              $dotD = [single]$(if ($isSmall) { $r * 0.36 } else { $r * 0.33 })
              $g.FillEllipse($glyphBrush, ($cx - $dotD / 2), ($cy + 0.42 * $r - $dotD / 2), $dotD, $dotD)
          }
          'permanent-error' {
              $d = [single]($r * 0.34)
              StateStroke $g '#FFFFFF' $sw @((StatePoint ($cx - $d) ($cy - $d)), (StatePoint ($cx + $d) ($cy + $d)))
              StateStroke $g '#FFFFFF' $sw @((StatePoint ($cx + $d) ($cy - $d)), (StatePoint ($cx - $d) ($cy + $d)))
          }
          'excluded' {
              $d = [single]($r * 0.37)
              StateStroke $g '#FFFFFF' $sw @((StatePoint ($cx - $d) ($cy + $d)), (StatePoint ($cx + $d) ($cy - $d)))
          }
          'offline' {
              $dotD = [single]$(if ($isSmall) { $r * 0.56 } else { $r * 0.52 })
              $g.FillEllipse($glyphBrush, ($cx - $dotD / 2), ($cy - $dotD / 2), $dotD, $dotD)
          }
      }
  } finally {
      $glyphBrush.Dispose()
      $fillBrush.Dispose()
      $ringBrush.Dispose()
      $shadowBrush.Dispose()
      $g.Dispose()
  }

  $res = [Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $t = [Drawing.Graphics]::FromImage($res)
  $ia = [Drawing.Imaging.ImageAttributes]::new()
  try {
      $t.Clear([Drawing.Color]::Transparent)
      $t.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::HighQuality
      $t.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
      $t.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
      $t.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
      $ia.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY)
      $t.DrawImage($bmp, [Drawing.Rectangle]::new(0,0,$Size,$Size), 0, 0, $bmp.Width, $bmp.Height, [Drawing.GraphicsUnit]::Pixel, $ia)
  } finally {
      $ia.Dispose()
      $t.Dispose()
      $bmp.Dispose()
  }
  return $res
}

function EPoint($x,$y){[Drawing.PointF]::new($x,$y)}
function EColor($s){[Drawing.ColorTranslator]::FromHtml($s)}
function EPen($s,[single]$w=1.65){$p=[Drawing.Pen]::new((EColor $s),$w);$p.StartCap=$p.EndCap=[Drawing.Drawing2D.LineCap]::Round;$p.LineJoin=[Drawing.Drawing2D.LineJoin]::Round;return $p}
function ELine($g,$pen,$points){$g.DrawLines($pen,[Drawing.PointF[]]$points)}
function ECircle($g,$pen){$g.DrawEllipse($pen,2.25,2.25,15.5,15.5)}
# Explorer supplies the gap between slots. Fit the complete stroked outline
# to the icon canvas before downsampling, without a second inset.
function Set-ExplorerBounds($g,$canvas,$x,$y,$width,$height){
    $g.ScaleTransform([single]($canvas/$width),[single]($canvas/$height))
    $g.TranslateTransform([single](-$x),[single](-$y))
}
function New-ExplorerStateIcon([string]$Kind,[int]$Size){
 $canvas=$Size*6;$big=[Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb);$g=[Drawing.Graphics]::FromImage($big);$g.Clear([Drawing.Color]::Transparent)
 $g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias;$g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
 switch($Kind){
  'conflict'{Set-ExplorerBounds $g $canvas 1.075 1.675 17.85 16.25}
  'syncing'{Set-ExplorerBounds $g $canvas 1.675 2.975 16.65 14.05}
  default{Set-ExplorerBounds $g $canvas 1.425 1.425 17.15 17.15}
 }
 $color=switch($Kind){'excluded'{$ExplorerInk.excluded}'permanent-error'{'#CF4551'}'conflict'{'#B5840B'}'syncing'{'#2584CF'}'synced'{'#258854'}'retry'{'#5D7C99'}default{'#737E8A'}}
 $p=EPen $color
 try{
 switch($Kind){
  'excluded'{ECircle $g $p;ELine $g $p @((EPoint 6 10),(EPoint 14 10))}
  'permanent-error'{ECircle $g $p;ELine $g $p @((EPoint 6.7 6.7),(EPoint 13.3 13.3));ELine $g $p @((EPoint 13.3 6.7),(EPoint 6.7 13.3))}
  'conflict'{ELine $g $p @((EPoint 10 2.5),(EPoint 18.1 17.1),(EPoint 1.9 17.1),(EPoint 10 2.5));ELine $g $p @((EPoint 10 7.2),(EPoint 10 11.8));$b=[Drawing.SolidBrush]::new((EColor $color));try{$g.FillEllipse($b,9.15,13.1,1.7,1.7)}finally{$b.Dispose()}}
  'retry'{ECircle $g $p;ELine $g $p @((EPoint 10 5.7),(EPoint 10 10.3),(EPoint 13.3 12.5))}
  'syncing'{ELine $g $p @((EPoint 2.5 7),(EPoint 17.5 7));ELine $g $p @((EPoint 14.2 3.8),(EPoint 17.5 7),(EPoint 14.2 10.2));ELine $g $p @((EPoint 17.5 13),(EPoint 2.5 13));ELine $g $p @((EPoint 5.8 9.8),(EPoint 2.5 13),(EPoint 5.8 16.2))}
  'paused'{ECircle $g $p;ELine $g $p @((EPoint 7.6 6.1),(EPoint 7.6 13.9));ELine $g $p @((EPoint 12.4 6.1),(EPoint 12.4 13.9))}
  'synced'{ECircle $g $p;ELine $g $p @((EPoint 5.8 10),(EPoint 9 13.1),(EPoint 14.2 7.6))}
  'offline'{ECircle $g $p;ELine $g $p @((EPoint 6.8 13.2),(EPoint 13.2 6.8))}
  default{throw 'unknown Explorer state'}
 }
 }finally{$p.Dispose();$g.Dispose()}
 $im=[Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb);$t=[Drawing.Graphics]::FromImage($im);$t.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic;$t.DrawImage($big,0,0,$Size,$Size);$t.Dispose();$big.Dispose();return $im
}

# Processor glyphs use the four independently reviewed transparent 24-unit shapes.
# They are assets only: their existence does not mean a particular file is transformed.
function New-ProcessorIcon([string]$Kind,[int]$Size) {
    if ($Kind -notin @('crypt','compress','pack','preview')) { throw "Unknown processor icon: $Kind" }
    if ($Size -notin @(16,20,24,32,48,64,128,256)) { throw "Unsupported icon size: $Size" }
    $box={param([Drawing.Graphics]$graphics,[Drawing.Pen]$outline,[single]$x,[single]$y,[single]$w,[single]$h,[single]$r)
        $q=Round-Box $x $y $w $h $r
        try{$graphics.DrawPath($outline,$q)}finally{$q.Dispose()}
    }
    $big=$g=$pen=$result=$target=$null;$complete=$false
    try {
        [int]$canvas=$Size*6
        $big=[Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $g=[Drawing.Graphics]::FromImage($big);$g.Clear([Drawing.Color]::Transparent)
        $g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias;$g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        switch($Kind){
            'crypt'    {Set-ExplorerBounds $g $canvas 5 2 14 19}
            'compress' {Set-ExplorerBounds $g $canvas 3 3 18 18}
            'pack'     {Set-ExplorerBounds $g $canvas 3.98 3.46 16.04 17.56}
            'preview'  {Set-ExplorerBounds $g $canvas 3 4 18 16}
        }
        $pen=Pen ([Drawing.ColorTranslator]::FromHtml($ExplorerInk[$Kind])) 2
        switch ($Kind) {
            'crypt' {
                & $box $g $pen 6 10 12 10 2
                $arch=[Drawing.Drawing2D.GraphicsPath]::new()
                try{$arch.AddLine(8,10,8,7);$arch.AddArc(8,3,8,8,180,180);$arch.AddLine(16,7,16,10);$g.DrawPath($pen,$arch)}finally{$arch.Dispose()}
                $g.DrawLine($pen,12,14,12,17)
            }
            'compress' {
                & $box $g $pen 4 4 16 16 2
                $g.DrawLine($pen,7,12,10,12);$g.DrawLines($pen,[Drawing.PointF[]]@((Pt 8 10),(Pt 10 12),(Pt 8 14)))
                $g.DrawLine($pen,17,12,14,12);$g.DrawLines($pen,[Drawing.PointF[]]@((Pt 16 10),(Pt 14 12),(Pt 16 14)))
            }
            'pack' {
                # Gift box: one closed lid/body and a tied bow touching the lid.
                & $box $g $pen 5 10 14 4 1
                & $box $g $pen 6 14 12 6 1
                $g.DrawLine($pen,12,10,12,20)
                $bow=[Drawing.Drawing2D.GraphicsPath]::new()
                try{
                    $bow.AddBezier([single]12,[single]10,[single]8,[single]9.5,[single]5.5,[single]8,[single]6,[single]5.5)
                    $bow.AddBezier([single]6,[single]5.5,[single]6.3,[single]4,[single]8.5,[single]4,[single]10,[single]6.5)
                    $bow.AddLine([single]10,[single]6.5,[single]12,[single]10)
                    $bow.StartFigure()
                    $bow.AddBezier([single]12,[single]10,[single]16,[single]9.5,[single]18.5,[single]8,[single]18,[single]5.5)
                    $bow.AddBezier([single]18,[single]5.5,[single]17.7,[single]4,[single]15.5,[single]4,[single]14,[single]6.5)
                    $bow.AddLine([single]14,[single]6.5,[single]12,[single]10)
                    $g.DrawPath($pen,$bow)
                }finally{$bow.Dispose()}
            }
            'preview' {
                & $box $g $pen 4 5 16 14 2
                $g.DrawEllipse($pen,[single]7.5,[single]8.5,[single]3,[single]3)
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 5 17),(Pt 10 13),(Pt 13 15),(Pt 16 11),(Pt 19 14)))
            }
        }
        $result=[Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $target=[Drawing.Graphics]::FromImage($result);$target.Clear([Drawing.Color]::Transparent)
        $target.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $target.DrawImage($big,0,0,$Size,$Size);$complete=$true;return $result
    } finally {
        if($null -ne $target){$target.Dispose()};if($null -ne $pen){$pen.Dispose()};if($null -ne $g){$g.Dispose()};if($null -ne $big){$big.Dispose()}
        if(-not $complete -and $null -ne $result){$result.Dispose()}
    }
}

function Assert-ExplorerBounds([Drawing.Bitmap]$Image,[string]$Name){
    $last=$Image.Width-1
    $left=$right=$top=$bottom=0
    for($i=0;$i -le $last;$i++){
        $left+=$Image.GetPixel(0,$i).A
        $right+=$Image.GetPixel($last,$i).A
        $top+=$Image.GetPixel($i,0).A
        $bottom+=$Image.GetPixel($i,$last).A
    }
    if(!$left -or !$right -or !$top -or !$bottom){
        throw "Empty Explorer icon edge in $Name at $($Image.Width) px"
    }
}

function Write-IconSet([string]$Name,[string]$Kind) {
    $sizes=@(16,20,24,32,48,64,128,256)
    $images=@()
    foreach($size in $sizes){
        $bitmap=if($Kind -eq 'app'){New-CloudIcon $size}elseif($Kind.StartsWith('state:')){New-StateIcon $Kind.Substring(6) $size}elseif($Kind.StartsWith('explorer:')){New-ExplorerStateIcon $Kind.Substring(9) $size}elseif($Kind.StartsWith('processor:')){New-ProcessorIcon $Kind.Substring(10) $size}else{$verb=$Kind.Split(':');New-VerbIcon $size $verb[0] $verb[1]}
        $ms=[IO.MemoryStream]::new()
        try{
            if($Kind -match '^(explorer:|processor:|include:|exclude:)'){
                Assert-ExplorerBounds $bitmap $Name
            }
            $bitmap.Save($ms,[Drawing.Imaging.ImageFormat]::Png);$images+=,$ms.ToArray()}finally{$ms.Dispose();$bitmap.Dispose()}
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
foreach($kind in @('exclude','include','history','mount','unmount','open','pin','preprocessor')){
    foreach($theme in @('light','dark')){
        Write-IconSet "verb-$kind-$theme.ico" "$($kind):$theme"
    }
}

foreach($state in @('excluded','permanent-error','conflict','retry','syncing','paused','synced','offline')){
    Write-IconSet "state-$state.ico" "state:$state"
}

foreach($state in @('excluded','permanent-error','conflict','retry','syncing','paused','synced','offline')){
    Write-IconSet "explorer-state-$state.ico" "explorer:$state"
}

foreach($processor in @('crypt','compress','pack','preview')){
    Write-IconSet "processor-$processor.ico" "processor:$processor"
}

# Only reserve resource 245; actual split layout publication is not implemented.
& (Join-Path $PSScriptRoot 'make-large-file-split-icon.ps1') -OutputPath (Join-Path $OutputDirectory 'processor-large-file-split.ico')

function New-WizardImage([int]$Width,[int]$Height,[string]$Name,[bool]$Large) {
    $scale = 2
    $sw = $Width * $scale
    $sh = $Height * $scale
    $hi = [Drawing.Bitmap]::new($sw,$sh,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [Drawing.Graphics]::FromImage($hi)
    $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.TextRenderingHint = [Drawing.Text.TextRenderingHint]::AntiAliasGridFit

    # Windows 11 Fluent cobalt-to-azure aurora backdrop
    $bg = [Drawing.Drawing2D.LinearGradientBrush]::new(
        [Drawing.Rectangle]::new(0, 0, $sw, $sh),
        [Drawing.Color]::FromArgb(7, 34, 78),
        [Drawing.Color]::FromArgb(36, 134, 224),
        [single]76
    )
    $blend = [Drawing.Drawing2D.ColorBlend]::new()
    $blend.Colors = [Drawing.Color[]]@(
        [Drawing.Color]::FromArgb(7, 34, 78),
        [Drawing.Color]::FromArgb(10, 56, 122),
        [Drawing.Color]::FromArgb(16, 94, 182),
        [Drawing.Color]::FromArgb(38, 138, 226)
    )
    $blend.Positions = [single[]]@(0.0, 0.38, 0.74, 1.0)
    $bg.InterpolationColors = $blend

    $icon = New-CloudIcon 256
    try {
        $g.FillRectangle($bg, 0, 0, $sw, $sh)

        # Soft upper-left cyan aurora bloom
        $auroraPath = [Drawing.Drawing2D.GraphicsPath]::new()
        try {
            $ax = [single](-$sw * 0.35)
            $ay = [single](-$sh * 0.14)
            $aw = [single]($sw * 1.45)
            $ah = [single]$(if ($Large) { $sw * 1.45 } else { $sh * 1.35 })
            $auroraPath.AddEllipse($ax, $ay, $aw, $ah)
            $auroraBrush = [Drawing.Drawing2D.PathGradientBrush]::new($auroraPath)
            try {
                $auroraBrush.CenterPoint = [Drawing.PointF]::new([single]($sw * 0.24), [single]($sh * 0.15))
                $auroraBrush.CenterColor = [Drawing.Color]::FromArgb(76, 54, 202, 246)
                $auroraBrush.SurroundColors = [Drawing.Color[]]@([Drawing.Color]::FromArgb(0, 54, 202, 246))
                $g.FillPath($auroraBrush, $auroraPath)
            } finally { $auroraBrush.Dispose() }
        } finally { $auroraPath.Dispose() }

        # Luminous soft halo behind the Fluent cloud mark
        $haloPath = [Drawing.Drawing2D.GraphicsPath]::new()
        try {
            $hcx = [single]($sw * 0.50)
            $hcy = [single]$(if ($Large) { $sh * 0.38 } else { $sh * 0.50 })
            $hr = [single]$(if ($Large) { $sw * 0.58 } else { $sw * 0.65 })
            $haloPath.AddEllipse(($hcx - $hr), ($hcy - $hr), ($hr * 2), ($hr * 2))
            $haloBrush = [Drawing.Drawing2D.PathGradientBrush]::new($haloPath)
            try {
                $haloBrush.CenterPoint = [Drawing.PointF]::new($hcx, $hcy)
                $haloBrush.CenterColor = [Drawing.Color]::FromArgb(62, 80, 212, 255)
                $haloBrush.SurroundColors = [Drawing.Color[]]@([Drawing.Color]::FromArgb(0, 80, 212, 255))
                $g.FillPath($haloBrush, $haloPath)
            } finally { $haloBrush.Dispose() }
        } finally { $haloPath.Dispose() }

        # Subtle lower Fluent glass arc highlight
        $arcRect = if ($Large) {
            [Drawing.RectangleF]::new([single](-$sw * 0.55), [single]($sh * 0.755), [single]($sw * 2.10), [single]($sh * 0.96))
        } else {
            [Drawing.RectangleF]::new([single](-$sw * 0.55), [single]($sh * 0.68), [single]($sw * 2.10), [single]($sh * 1.20))
        }
        $arcFill = [Drawing.Drawing2D.LinearGradientBrush]::new(
            [Drawing.PointF]::new(0, $arcRect.Top),
            [Drawing.PointF]::new(0, [single]$sh),
            [Drawing.Color]::FromArgb(34, 215, 244, 255),
            [Drawing.Color]::FromArgb(8, 120, 210, 255)
        )
        $arcRimBrush = [Drawing.Drawing2D.LinearGradientBrush]::new(
            [Drawing.PointF]::new(0, $arcRect.Top),
            [Drawing.PointF]::new([single]$sw, $arcRect.Top),
            [Drawing.Color]::FromArgb(0, 190, 238, 255),
            [Drawing.Color]::FromArgb(0, 190, 238, 255)
        )
        $rimBlend = [Drawing.Drawing2D.ColorBlend]::new()
        $rimBlend.Colors = [Drawing.Color[]]@(
            [Drawing.Color]::FromArgb(0, 190, 238, 255),
            [Drawing.Color]::FromArgb(92, 224, 248, 255),
            [Drawing.Color]::FromArgb(0, 190, 238, 255)
        )
        $rimBlend.Positions = [single[]]@(0.0, 0.5, 1.0)
        $arcRimBrush.InterpolationColors = $rimBlend
        $arcPen = [Drawing.Pen]::new($arcRimBrush, [single]$(if ($Large) { 2.0 } else { 1.6 }))
        try {
            $g.FillEllipse($arcFill, $arcRect)
            $g.DrawEllipse($arcPen, $arcRect)
        } finally {
            $arcPen.Dispose()
            $arcRimBrush.Dispose()
            $arcFill.Dispose()
        }

        if ($Large) {
            $iconSize = [single](96 * $scale)
            $iconX = [single](($sw - $iconSize) / 2.0)
            $iconY = [single](68 * $scale)
            Draw-BitmapTileFlip $g $icon $iconX $iconY $iconSize $iconSize

            # Clean language-neutral "CloudSync" wordmark + Fluent cyan accent bar
            $font = [Drawing.Font]::new('Segoe UI Semibold', [single](20 * $scale), [Drawing.FontStyle]::Regular, [Drawing.GraphicsUnit]::Pixel)
            $sf = [Drawing.StringFormat]::new()
            $sf.Alignment = [Drawing.StringAlignment]::Center
            $sf.LineAlignment = [Drawing.StringAlignment]::Near
            $shadowTxt = [Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(72, 4, 22, 54))
            $accentBrush = [Drawing.Drawing2D.LinearGradientBrush]::new(
                [Drawing.PointF]::new([single](($sw - 30 * $scale) / 2.0), 0),
                [Drawing.PointF]::new([single](($sw + 30 * $scale) / 2.0), 0),
                [Drawing.Color]::FromArgb(180, 56, 189, 248),
                [Drawing.Color]::FromArgb(180, 56, 189, 248)
            )
            $accentBlend = [Drawing.Drawing2D.ColorBlend]::new()
            $accentBlend.Colors = [Drawing.Color[]]@(
                [Drawing.Color]::FromArgb(165, 56, 189, 248),
                [Drawing.Color]::FromArgb(255, 130, 236, 255),
                [Drawing.Color]::FromArgb(165, 56, 189, 248)
            )
            $accentBlend.Positions = [single[]]@(0.0, 0.5, 1.0)
            $accentBrush.InterpolationColors = $accentBlend
            $barPath = New-RoundedRectPath ([single](($sw - 30 * $scale) / 2.0)) ([single](211 * $scale)) ([single](30 * $scale)) ([single](2.6 * $scale)) ([single](1.3 * $scale))
            try {
                $textRectShadow = [Drawing.RectangleF]::new(0, [single](177.5 * $scale), [single]$sw, [single](40 * $scale))
                $textRect = [Drawing.RectangleF]::new(0, [single](176 * $scale), [single]$sw, [single](40 * $scale))
                $g.DrawString('CloudSync', $font, $shadowTxt, $textRectShadow, $sf)
                $g.DrawString('CloudSync', $font, [Drawing.Brushes]::White, $textRect, $sf)
                $g.FillPath($accentBrush, $barPath)
            } finally {
                $barPath.Dispose()
                $accentBrush.Dispose()
                $shadowTxt.Dispose()
                $sf.Dispose()
                $font.Dispose()
            }
        } else {
            $pad = [single](5 * $scale)
            Draw-BitmapTileFlip $g $icon $pad $pad ([single]($sw - 2 * $pad)) ([single]($sh - 2 * $pad))
        }
    } finally {
        $icon.Dispose()
        $bg.Dispose()
        $g.Dispose()
    }

    $bmp = [Drawing.Bitmap]::new($Width,$Height,[Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $dg = [Drawing.Graphics]::FromImage($bmp)
    $ia = [Drawing.Imaging.ImageAttributes]::new()
    try {
        $dg.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::HighQuality
        $dg.InterpolationMode = [Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $dg.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $dg.CompositingQuality = [Drawing.Drawing2D.CompositingQuality]::HighQuality
        $ia.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY)
        $dg.DrawImage($hi, [Drawing.Rectangle]::new(0,0,$Width,$Height), 0, 0, $hi.Width, $hi.Height, [Drawing.GraphicsUnit]::Pixel, $ia)
    } finally {
        $ia.Dispose()
        $dg.Dispose()
        $hi.Dispose()
    }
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

foreach ($v in $script:CloudIconBitmapCache.Values) { if ($null -ne $v) { $v.Dispose() } }
