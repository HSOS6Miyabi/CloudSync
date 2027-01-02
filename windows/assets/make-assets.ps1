param([Parameter(Mandatory=$true)][string]$OutputDirectory,[switch]$InstallerOnly,[switch]$StateOnly)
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
# Remove only a near-white, partially transparent source matte pixel. Leave
# alpha, original silhouette, opaque highlights and central white glyph intact.
# An edge pixel borrows neighbouring opaque cloud colour, never a white canvas.
function Repair-CloudEdgeMatte([Drawing.Bitmap]$Bitmap) {
    for($y=0;$y -lt $Bitmap.Height;$y++){
        for($x=0;$x -lt $Bitmap.Width;$x++){
            $p=$Bitmap.GetPixel($x,$y)
            if($p.A -eq 0 -or $p.A -ge 245 -or $p.R -lt 242 -or $p.G -lt 242 -or $p.B -lt 242){continue}
            $best=$null;$dist=[int]::MaxValue
            for($dy=-3;$dy -le 3;$dy++){
                for($dx=-3;$dx -le 3;$dx++){
                    $nx=$x+$dx;$ny=$y+$dy;$d=$dx*$dx+$dy*$dy
                    if($nx -lt 0 -or $ny -lt 0 -or $nx -ge $Bitmap.Width -or $ny -ge $Bitmap.Height -or $d -ge $dist){continue}
                    $q=$Bitmap.GetPixel($nx,$ny)
                    if($q.A -ge 245 -and ($q.R -lt 242 -or $q.G -lt 242 -or $q.B -lt 242)){ $best=$q;$dist=$d }
                }
            }
            if($null -ne $best){$Bitmap.SetPixel($x,$y,[Drawing.Color]::FromArgb($p.A,$best.R,$best.G,$best.B))}
            else{$Bitmap.SetPixel($x,$y,[Drawing.Color]::FromArgb($p.A,224,224,224))}
        }
    }
}
$script:CloudCropCache=@{}
function Get-CloudCropRect([Drawing.Bitmap]$Source){
    if(!$script:CloudCropCache.ContainsKey($Source)){
        # Fit to the effective shadow support rather than alpha=1 tails:
        # alpha < 4/255 alone may quantize to a blank whole column at native
        # size. Preserve the full visible contour and uniform source scale.
        $l=$Source.Width;$r=-1;$t=$Source.Height;$b=-1
        for($y=0;$y -lt $Source.Height;$y++){
            for($x=0;$x -lt $Source.Width;$x++){
                if($Source.GetPixel($x,$y).A -ge 4){
                    $l=[Math]::Min($l,$x);$r=[Math]::Max($r,$x)
                    $t=[Math]::Min($t,$y);$b=[Math]::Max($b,$y)
                }
            }
        }
        if($r -lt $l -or $b -lt $t){throw 'Empty effective original cloud alpha'}
        $extent=[int][Math]::Max($r-$l+1,$b-$t+1)
        $x=[int][Math]::Floor(($l+$r+1-$extent)/2.0)
        # Preserve the optical vertical placement, with the cloud's natural
        # top/bottom transparency, not a distorted square silhouette.
        $y=[int][Math]::Floor(($Source.Height-$extent)/2.0)
        if($x -lt 0 -or $y -lt 0 -or $x+$extent -gt $Source.Width -or $y+$extent -gt $Source.Height -or
           $x -gt $l -or $x+$extent-1 -lt $r -or $y -gt $t -or $y+$extent-1 -lt $b){
            throw 'Cloud crop would clip the effective visible contour'
        }
        $script:CloudCropCache[$Source]=[Drawing.Rectangle]::new($x,$y,$extent,$extent)
    }
    return $script:CloudCropCache[$Source]
}
function Get-CloudDrawRect([Drawing.Bitmap]$Source,[int]$Size){
    # The small original is already fitted and its established optical
    # placement/anti-aliasing must remain byte-identical.
    if($Size -le 24){return [Drawing.RectangleF]::new(0,0,$Size,$Size)}
    $crop=Get-CloudCropRect $Source
    $fit=[single]($Size/[double]$crop.Width)
    # The matching transform used by the state glyph's optical placement
    # maps original full-canvas coordinates to this exact source crop.
    return [Drawing.RectangleF]::new(-$crop.X*$fit,-$crop.Y*$fit,$Source.Width*$fit,$Source.Height*$fit)
}
function Draw-CloudRect([Drawing.Graphics]$Graphics,[Drawing.Bitmap]$Source,[int]$Size,[Drawing.Imaging.ImageAttributes]$Attributes){
    $crop=Get-CloudCropRect $Source
    # Render the source crop directly into the integer native-sized target.
    # GDI+'s fractional three-point destination can round/shift small
    # rasters asymmetrically. Never resize an already-rendered icon or add
    # artificial edge pixels to make the bounds assertion pass.
    $Graphics.DrawImage($Source,[Drawing.Rectangle]::new(0,0,$Size,$Size),$crop.X,$crop.Y,$crop.Width,$crop.Height,[Drawing.GraphicsUnit]::Pixel,$Attributes)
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
            if($Size -le 24){
                $tg.DrawImage($src,[Drawing.Rectangle]::new(0,0,$Size,$Size),0,0,$src.Width,$src.Height,[Drawing.GraphicsUnit]::Pixel,$ia)
            }else{Draw-CloudRect $tg $src $Size $ia}
        } finally {
            $ia.Dispose()
            $tg.Dispose()
        }
        Repair-CloudEdgeMatte $bmp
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

    # A missing raster source must not bring back the old arrows or a tile.
    $cloud = New-StateCloudPath
    $fill = [Drawing.Drawing2D.LinearGradientBrush]::new([Drawing.RectangleF]::new(1,3,22,18),(StateColor '#36A9F0'),(StateColor '#0066C1'),[single]90)
    $edge = Pen (StateColor '#00549B') 0.65
    try {
        $g.FillPath($fill,$cloud)
        $g.DrawPath($edge,$cloud)
    }finally{$edge.Dispose();$fill.Dispose();$cloud.Dispose();$g.Dispose()}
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
    'decrypt-error' = '#D13438'
}

function New-VerbIcon([int]$Size,[string]$Kind,[string]$Theme){
    $canvas=$Size*6
    $big=[Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g=[Drawing.Graphics]::FromImage($big);$g.Clear([Drawing.Color]::Transparent);$g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias;$g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    # Windows 11 Fluent 2 monoline context-menu ink tokens (strictly uniform across verbs).
    $ink=if($Theme -eq 'dark'){[Drawing.Color]::FromArgb(243,243,243)}else{[Drawing.Color]::FromArgb(27,27,27)}
    # Crisp thin Fluent 2 stroke: 1.0px on 16px grid / 1.5px on 24px grid.
    $stroke=if($Size -le 20){1.65}else{1.5}
    $edge=2-$stroke/2
    Set-ExplorerBounds $g $canvas $edge $edge (20+$stroke) (20+$stroke)
    $pen=Pen $ink $stroke
    $fill=[Drawing.SolidBrush]::new($ink)
    try {
        switch($Kind){
            'exclude' {
                $g.DrawEllipse($pen,2,2,20,20)
                $g.DrawLine($pen,[single]5.0,[single]5.0,[single]19.0,[single]19.0)
            }
            'include' {
                $g.DrawEllipse($pen,2,2,20,20)
                $g.DrawLine($pen,[single]7,[single]12,[single]17,[single]12)
                $g.DrawLine($pen,[single]12,[single]7,[single]12,[single]17)
            }
            'history' {
                $g.DrawArc($pen,2,2,20,20,192,312)
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 2 4),(Pt 2 10),(Pt 8 10)))
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 12 6),(Pt 12 12),(Pt 16 15)))
            }
            {$_ -in @('mount','unmount')} {
                $drive=Round-Box 2 14.5 20 7.5 2.2
                try{$g.DrawPath($pen,$drive)}finally{$drive.Dispose()}
                $g.FillEllipse($fill,[single]5.2,[single]17.3,[single]1.9,[single]1.9)
                $g.DrawLine($pen,[single]12,[single]2,[single]12,[single]11)
                if($Kind -eq 'mount'){
                    $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 7.6 6.4),(Pt 12 2),(Pt 16.4 6.4)))
                }else{
                    $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 7.6 6.4),(Pt 12 11),(Pt 16.4 6.4)))
                }
            }
            'open' {
                $g.DrawArc($pen,2,2,6,6,180,90)
                $g.DrawLine($pen,[single]5,[single]2,[single]11.5,[single]2)
                $g.DrawLine($pen,[single]2,[single]5,[single]2,[single]19)
                $g.DrawArc($pen,2,16,6,6,90,90)
                $g.DrawLine($pen,[single]5,[single]22,[single]19,[single]22)
                $g.DrawArc($pen,16,16,6,6,0,90)
                $g.DrawLine($pen,[single]22,[single]19,[single]22,[single]12.5)
                $g.DrawLine($pen,[single]11,[single]13,[single]22,[single]2)
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 15.5 2),(Pt 22 2),(Pt 22 8.5)))
            }
            'pin' {
                $g.DrawPolygon($pen,[Drawing.PointF[]]@((Pt 14 2),(Pt 22 10),(Pt 20 12),(Pt 18 12),(Pt 14 16),(Pt 14 20),(Pt 4 10),(Pt 8 10),(Pt 12 6),(Pt 12 4)))
                $g.DrawLine($pen,[single]9,[single]15,[single]2,[single]22)
            }
            'preprocessor' {
                $r=[single]2.5
                $y1=[single](2+$r)
                $y2=[single]12
                $y3=[single](22-$r)
                foreach($knob in @((Pt 8.5 $y1),(Pt 16 $y2),(Pt 7.5 $y3))){
                    if($knob.X-$r -gt 2){$g.DrawLine($pen,[single]2,$knob.Y,[single]($knob.X-$r),$knob.Y)}
                    if($knob.X+$r -lt 22){$g.DrawLine($pen,[single]($knob.X+$r),$knob.Y,[single]22,$knob.Y)}
                    $g.DrawEllipse($pen,[single]($knob.X-$r),[single]($knob.Y-$r),[single](2*$r),[single](2*$r))
                }
            }
            'conflict' {
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 12 2),(Pt 22 12),(Pt 12 22),(Pt 2 12),(Pt 12 2)))
                $g.DrawLine($pen,[single]12,[single]7.4,[single]12,[single]13.4)
                $g.FillEllipse($fill,[single]11.0,[single]15.8,[single]2.0,[single]2.0)
            }
            'reconcile' {
                $g.DrawLine($pen,[single]2,[single]22,[single]15.5,[single]8.5)
                $g.DrawLine($pen,[single]13.2,[single]10.8,[single]17.2,[single]6.8)
                $g.DrawLine($pen,[single]18.5,[single]2,[single]18.5,[single]9)
                $g.DrawLine($pen,[single]15,[single]5.5,[single]22,[single]5.5)
                $g.DrawLine($pen,[single]17.5,[single]14.5,[single]17.5,[single]22)
                $g.DrawLine($pen,[single]14.5,[single]17.5,[single]22,[single]17.5)
                $g.DrawLine($pen,[single]6,[single]3.5,[single]6,[single]8.5)
                $g.DrawLine($pen,[single]3.5,[single]6,[single]8.5,[single]6)
            }
            'free-space' {
                $g.DrawArc($pen,2,6.8,6.7,6.7,90,175)
                $g.DrawArc($pen,6.4,2,10.2,10.2,185,170)
                $g.DrawArc($pen,15.3,6.8,6.7,6.7,275,175)
                $g.DrawLine($pen,[single]5.35,[single]13.5,[single]8.2,[single]13.5)
                $g.DrawLine($pen,[single]15.8,[single]13.5,[single]18.65,[single]13.5)
                $g.DrawLine($pen,[single]12,[single]22,[single]12,[single]11.2)
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 8.2 14.8),(Pt 12 11.0),(Pt 15.8 14.8)))
            }
            'download-device' {
                $g.DrawLine($pen,[single]12,[single]2,[single]12,[single]15.5)
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 7.2 10.8),(Pt 12 15.6),(Pt 16.8 10.8)))
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 2 15.5),(Pt 2 22),(Pt 22 22),(Pt 22 15.5)))
            }
            'always-keep' {
                $shield=[Drawing.Drawing2D.GraphicsPath]::new()
                try{
                    $shield.AddLine([single]12,[single]2,[single]22,[single]5.8)
                    $shield.AddBezier([single]22,[single]5.8,[single]22,[single]14.2,[single]17.5,[single]19.2,[single]12,[single]22)
                    $shield.AddBezier([single]6.5,[single]19.2,[single]2,[single]14.2,[single]2,[single]5.8,[single]2,[single]5.8)
                    $shield.CloseFigure()
                    $g.DrawPath($pen,$shield)
                }finally{$shield.Dispose()}
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 7.5 11.8),(Pt 10.7 15.2),(Pt 16.7 8.6)))
            }
            'junction' {
                $g.DrawPolygon($pen,[Drawing.PointF[]]@((Pt 2 2),(Pt 9 2),(Pt 12 5),(Pt 22 5),(Pt 22 22),(Pt 2 22)))
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 6.5 17.5),(Pt 6.5 12.2),(Pt 17.2 12.2)))
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 13.8 9.0),(Pt 17.2 12.2),(Pt 13.8 15.4)))
                $g.FillEllipse($fill,[single]5.1,[single]16.1,[single]2.8,[single]2.8)
            }
            'hardlink' {
                $front=Round-Box 2 2 12.5 14.5 2
                $back=Round-Box 9.5 7.5 12.5 14.5 2
                try{
                    $g.DrawPath($pen,$front)
                    $g.DrawPath($pen,$back)
                }finally{$front.Dispose();$back.Dispose()}
                $g.DrawLine($pen,[single]7,[single]12,[single]14.5,[single]12)
                $g.DrawLine($pen,[single]11.5,[single]15.2,[single]17.5,[single]15.2)
            }
            'symlink' {
                $g.DrawArc($pen,2,9.5,12.5,12.5,35,235)
                $g.DrawArc($pen,9.5,2,12.5,12.5,215,235)
                $g.DrawLine($pen,[single]8.2,[single]15.8,[single]15.8,[single]8.2)
                $g.DrawLine($pen,[single]5.2,[single]10.8,[single]10.8,[single]5.2)
                $g.DrawLine($pen,[single]13.2,[single]18.8,[single]18.8,[single]13.2)
            }
            'toggle-compress' {
                $box=Round-Box 2 2 20 20 2.6
                try{$g.DrawPath($pen,$box)}finally{$box.Dispose()}
                $g.DrawLine($pen,[single]12,[single]2,[single]12,[single]5)
                $g.DrawLine($pen,[single]12,[single]7,[single]14.2,[single]7)
                $g.DrawLine($pen,[single]9.8,[single]9.8,[single]12,[single]9.8)
                $g.DrawLine($pen,[single]12,[single]12.6,[single]14.2,[single]12.6)
                $pull=Round-Box 9.5 14.5 5 5.2 1.2
                try{$g.DrawPath($pen,$pull)}finally{$pull.Dispose()}
            }
            'toggle-crypt' {
                $g.DrawEllipse($pen,2,7,10,10)
                $g.DrawEllipse($pen,5.5,10.5,3,3)
                $g.DrawLine($pen,[single]12,[single]12,[single]22,[single]12)
                $g.DrawLine($pen,[single]18,[single]12,[single]18,[single]16.5)
                $g.DrawLine($pen,[single]22,[single]12,[single]22,[single]15.5)
                $g.DrawLine($pen,[single]7,[single]7,[single]7,[single]2)
                $g.DrawLine($pen,[single]7,[single]17,[single]7,[single]22)
            }
            'toggle-split' {
                $left=Round-Box 2 3 7.5 18 1.8
                $right=Round-Box 14.5 3 7.5 18 1.8
                try{$g.DrawPath($pen,$left);$g.DrawPath($pen,$right)}finally{$left.Dispose();$right.Dispose()}
                $g.DrawLine($pen,[single]12,[single]2,[single]12,[single]5.5)
                $g.DrawLine($pen,[single]12,[single]8.5,[single]12,[single]11.5)
                $g.DrawLine($pen,[single]12,[single]14.5,[single]12,[single]17.5)
                $g.DrawLine($pen,[single]12,[single]20,[single]12,[single]22)
            }
            'toggle-pack' {
                $g.DrawPolygon($pen,[Drawing.PointF[]]@((Pt 12 2),(Pt 22 7),(Pt 22 17),(Pt 12 22),(Pt 2 17),(Pt 2 7)))
                $g.DrawLines($pen,[Drawing.PointF[]]@((Pt 2 7),(Pt 12 12),(Pt 22 7)))
                $g.DrawLine($pen,[single]12,[single]12,[single]12,[single]22)
            }
            'toggle-preview' {
                # Eye contour explicitly spanning (2,12) to (22,12) + vertical ticks touching y=2 and y=22.
                $eye=[Drawing.Drawing2D.GraphicsPath]::new()
                try{
                    $eye.AddBezier([single]2,[single]12,[single]6,[single]4.2,[single]18,[single]4.2,[single]22,[single]12)
                    $eye.AddBezier([single]18,[single]19.8,[single]6,[single]19.8,[single]2,[single]12,[single]2,[single]12)
                    $eye.CloseFigure()
                    $g.DrawPath($pen,$eye)
                }finally{$eye.Dispose()}
                $g.DrawEllipse($pen,9,9,6,6)
                $g.DrawLine($pen,[single]12,[single]2,[single]12,[single]4.2)
                $g.DrawLine($pen,[single]12,[single]19.8,[single]12,[single]22)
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

function StateColor($hex){[Drawing.ColorTranslator]::FromHtml($hex)}
# The status cloud is one silhouette and one central glyph. Keep this
# independent of Explorer's file-state icons and the static app-brand ICO.
# At taskbar/tray sizes a corner badge would be scaled twice by the Shell.
function New-StateCloudPath {
    $path=[Drawing.Drawing2D.GraphicsPath]::new()
    $path.AddBezier(6.7,20.1,3.55,20.1,1.15,17.8,1.15,14.7)
    $path.AddBezier(1.15,14.7,1.15,11.7,3.25,9.5,6.1,9.15)
    $path.AddBezier(6.1,9.15,7.3,5.3,10.1,3.45,13.4,3.45)
    $path.AddBezier(13.4,3.45,17.3,3.45,20.1,6.4,20.15,10.4)
    $path.AddBezier(20.15,10.4,22.25,11.35,22.85,13.2,22.85,15.45)
    $path.AddBezier(22.85,15.45,22.85,18.1,20.65,20.1,17.9,20.1)
    $path.AddLine([single]17.9,[single]20.1,[single]6.7,[single]20.1)
    $path.CloseFigure()
    return $path
}
function New-StateIcon([string]$State,[int]$Size){
    # Reuse the actual original Fluent cloud raster, including its contour,
    # translucent rim, highlight, inner lighting and shadow. Change RGB only.
    $tone = switch ($State) {
        'syncing'         { 'blue' }
        'synced'          { 'green' }
        'permanent-error' { 'red' }
        'paused'          { 'gray' }
        'offline'         { 'purple' }
        {$_ -in @('conflict','retry','excluded')} { 'yellow' }
        default { throw 'unknown state' }
    }
    $rows = switch($tone) {
        'blue'   { @(@(1,0,0,0,0),@(0,1,0,0,0),@(0,0,1,0,0),@(0,0,0,1,0),@(0,0,0,0,1)) }
        'green'  { @(@(.75,0,.18,0,0),@(0,.04,.60,0,0),@(.10,.86,.04,0,0),@(0,0,0,1,0),@(0,0,0,0,1)) }
        'red'    { @(@(.05,.11,.12,0,0),@(0,.45,.39,0,0),@(.91,.015,.02,0,0),@(0,0,0,1,0),@(0,0,0,0,1)) }
        'purple' { @(@(.05,.04,.05,0,0),@(.15,.35,.12,0,0),@(.50,.22,.76,0,0),@(0,0,0,1,0),@(.015,.015,.02,0,1)) }
        'gray'   { @(@(.21,.21,.21,0,0),@(.72,.72,.72,0,0),@(.07,.07,.07,0,0),@(0,0,0,1,0),@(.05,.05,.05,0,1)) }
        'yellow' { @(@(0,0,0,0,0),@(.13,.34,.18,0,0),@(.86,.44,.06,0,0),@(0,0,0,1,0),@(.11,.09,.04,0,1)) }
    }
    $matrix=[Drawing.Imaging.ColorMatrix]::new()
    for($row=0;$row -lt 5;$row++){
        for($col=0;$col -lt 5;$col++){ $matrix.("Matrix{0}{1}" -f $row,$col)=[single]$rows[$row][$col] }
    }
    $super=1
    $c=$Size*$super
    $bmp=[Drawing.Bitmap]::new($c,$c,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g=[Drawing.Graphics]::FromImage($bmp)
    $source=Get-CloudIconSourceBitmap $(if($Size -le 24){'small'}else{'master'})
    $ownSource=$false
    if($null -eq $source){$source=New-CloudIcon $c;$ownSource=$true}
    $attributes=[Drawing.Imaging.ImageAttributes]::new()
    $ink='#FFFFFF'
    $glyphPen=Pen (StateColor $ink) $(if($Size -le 20){1.90}else{1.65})
    $glyphBrush=[Drawing.SolidBrush]::new((StateColor $ink))
    try {
        $g.Clear([Drawing.Color]::Transparent)
        $g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g.CompositingQuality=[Drawing.Drawing2D.CompositingQuality]::HighQuality
        $g.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $attributes.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY)
        $attributes.SetColorMatrix($matrix)
        $rect=if($ownSource){[Drawing.RectangleF]::new(0,0,$c,$c)}else{Get-CloudDrawRect $source $Size}
        if($Size -le 24 -or $ownSource){
            $g.DrawImage($source,[Drawing.Rectangle]::new(0,0,$c,$c),0,0,$source.Width,$source.Height,[Drawing.GraphicsUnit]::Pixel,$attributes)
        }else{Draw-CloudRect $g $source $Size $attributes}
        $viewScale=[single]($rect.Width/24.0)
        $g.TranslateTransform($rect.X,$rect.Y)
        $g.ScaleTransform($viewScale,$viewScale)
        # The original artwork placed its sync symbol below the canvas midpoint.
        # Scale around the original symbol's optical centre, rather than the
        # bounding box of the cloud; retain more ink at 16/20px for readability.
        $symbolScale=if($Size -le 20){[single]0.86}elseif($Size -le 32){[single]0.81}else{[single]0.78}
        $cx=[single](([Math]::Round(($rect.X+12*$viewScale)*2)/2-$rect.X)/$viewScale)
        $cy=[single](([Math]::Round(($rect.Y+13.5*$viewScale)*2)/2-$rect.Y)/$viewScale)
        $g.TranslateTransform($cx,$cy)
        $g.ScaleTransform($symbolScale,$symbolScale)
        $g.TranslateTransform(-12,-12.8)
        # A subtle dark edge preserves the requested white yellow-cloud
        # symbols against the original bright crown highlights.
        if($tone -eq 'yellow'){
            $edgeInk=[Drawing.Color]::FromArgb(125,113,63,3)
            $edgePen=Pen $edgeInk ([single]($glyphPen.Width+0.9))
            $edgeBrush=[Drawing.SolidBrush]::new($edgeInk)
            try{
                if($State -eq 'excluded'){ $g.DrawLine($edgePen,9,16,15,9.5) }
                else{ $g.DrawLine($edgePen,12,9.0,12,13.1);$g.FillEllipse($edgeBrush,10.6,15.3,2.8,2.8) }
            }finally{$edgePen.Dispose();$edgeBrush.Dispose()}
        }
        switch($State) {
            'synced' {
                $g.DrawLines($glyphPen,[Drawing.PointF[]]@((Pt 7.7 13.0),(Pt 10.7 16.0),(Pt 16.6 9.9)))
            }
            'syncing' {
                $arc=[Drawing.RectangleF]::new(7.7,8.3,8.6,8.6)
                $glyphPen.Width=[single]$(if($Size -le 20){1.7}else{1.45})
                $g.DrawArc($glyphPen,$arc,[single]195,[single]142)
                $g.DrawArc($glyphPen,$arc,[single]15,[single]142)
                $g.DrawLines($glyphPen,[Drawing.PointF[]]@((Pt 13.1 11.5),(Pt 16.0 11.2),(Pt 16.15 8.3)))
                $g.DrawLines($glyphPen,[Drawing.PointF[]]@((Pt 10.9 13.7),(Pt 8.0 14.0),(Pt 7.85 16.9)))
            }
            'paused' {
                $g.DrawLine($glyphPen,10,9.5,10,16)
                $g.DrawLine($glyphPen,14,9.5,14,16)
            }
            {$_ -eq 'retry' -or $_ -eq 'conflict'} {
                $g.DrawLine($glyphPen,12,9.0,12,13.1)
                $g.FillEllipse($glyphBrush,10.95,15.65,2.1,2.1)
            }
            'permanent-error' {
                $g.DrawLine($glyphPen,9,9.7,15,15.7)
                $g.DrawLine($glyphPen,15,9.7,9,15.7)
            }
            'excluded' { $g.DrawLine($glyphPen,9,16,15,9.5) }
            'offline' {
                # Classical no-signal: inverted antenna, vertical mast and a
                # small crossing mark at bottom right. Never use a lock.
                $glyphPen.Width=[single]$(if($Size -le 20){1.75}else{1.45})
                $g.DrawLines($glyphPen,[Drawing.PointF[]]@((Pt 7.4 8.8),(Pt 15.4 8.8),(Pt 11.4 12.9),(Pt 7.4 8.8)))
                $g.DrawLine($glyphPen,11.4,12.9,11.4,16.7)
                $g.DrawLine($glyphPen,14.2,13.5,17.2,16.5)
                $g.DrawLine($glyphPen,17.2,13.5,14.2,16.5)
            }
        }
    }finally{
        $glyphBrush.Dispose();$glyphPen.Dispose();$attributes.Dispose();if($ownSource){$source.Dispose()};$g.Dispose()
    }
    Repair-CloudEdgeMatte $bmp
    return $bmp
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
# Some Explorer views show a transfer glyph without the native progress bar.
# The optional second status slot uses an up arrow and a horizontal meter.
function New-UploadProgressIcon([int]$Step,[int]$Size){
    if($Step -lt 0 -or $Step -gt 10){throw "Invalid upload progress resource"}
    $canvas=$Size*6
    $big=[Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g=[Drawing.Graphics]::FromImage($big)
    $arrow=EPen '#0078D4' 2.4
    $track=EPen '#97A4B5' 5
    $bar=EPen '#0078D4' 5
    try{
        $g.Clear([Drawing.Color]::Transparent)
        $g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        Set-ExplorerBounds $g $canvas 0 0 20 20
        ELine $g $arrow @((EPoint 4.8 6.4),(EPoint 10 1.2),(EPoint 15.2 6.4))
        ELine $g $arrow @((EPoint 10 1.3),(EPoint 10 11.4))
        ELine $g $track @((EPoint 2.5 17.5),(EPoint 17.5 17.5))
        # The first band is published only after the first actual byte.
        # Keep a visible start marker at small sizes, with the exact value
        # supplied separately in the Shell property.
        $extent=if($Step -eq 0){1.2}else{$Step*2}
        $g.SetClip([Drawing.RectangleF]::new(0,14,$extent,6))
        ELine $g $bar @((EPoint 2.5 17.5),(EPoint 17.5 17.5))
        $image=[Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $out=[Drawing.Graphics]::FromImage($image)
        try{
            $out.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
            $out.DrawImage($big,0,0,$Size,$Size)
            return $image
        }finally{$out.Dispose()}
    }finally{$bar.Dispose();$track.Dispose();$arrow.Dispose();$g.Dispose();$big.Dispose()}
}

function New-ExplorerStateIcon([string]$Kind,[int]$Size){
 if($Kind -eq 'retry'){ $Kind='conflict' }
 $canvas=$Size*6;$big=[Drawing.Bitmap]::new($canvas,$canvas,[Drawing.Imaging.PixelFormat]::Format32bppArgb);$g=[Drawing.Graphics]::FromImage($big);$g.Clear([Drawing.Color]::Transparent)
 $g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias;$g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
 switch($Kind){
  'conflict'{Set-ExplorerBounds $g $canvas 1.075 1.675 17.85 16.25}
  'syncing'{Set-ExplorerBounds $g $canvas 1.675 2.975 16.65 14.05}
  'waiting-upload'{
      # Keep the circle visibly tight without clipping an opaque stroke:
      # reserve only half a native raster pixel for antialiasing, no whole
      # extra transparent border or sizing grid.
      $margin=[single](17.5*0.5/($Size-1))
      Set-ExplorerBounds $g $canvas (1.25-$margin) (1.25-$margin) (17.5+2*$margin) (17.5+2*$margin)
  }
  default{Set-ExplorerBounds $g $canvas 1.425 1.425 17.15 17.15}
 }
 $color=switch($Kind){'excluded'{$ExplorerInk.excluded}'permanent-error'{'#CF4551'}'conflict'{'#C79808'}'syncing'{'#2584CF'}'synced'{'#258854'}'waiting-upload'{'#E5A100'}default{'#737E8A'}}
 $p=EPen $color $(if($Kind -eq 'waiting-upload'){2.0}else{1.65})
 try{
 switch($Kind){
  'excluded'{ECircle $g $p;ELine $g $p @((EPoint 6 10),(EPoint 14 10))}
  'permanent-error'{ECircle $g $p;ELine $g $p @((EPoint 6.7 6.7),(EPoint 13.3 13.3));ELine $g $p @((EPoint 13.3 6.7),(EPoint 6.7 13.3))}
  'conflict'{ELine $g $p @((EPoint 10 2.5),(EPoint 18.1 17.1),(EPoint 1.9 17.1),(EPoint 10 2.5));ELine $g $p @((EPoint 10 7.2),(EPoint 10 11.8));$b=[Drawing.SolidBrush]::new((EColor $color));try{$g.FillEllipse($b,9.15,13.1,1.7,1.7)}finally{$b.Dispose()}}
  'syncing'{ELine $g $p @((EPoint 2.5 7),(EPoint 17.5 7));ELine $g $p @((EPoint 14.2 3.8),(EPoint 17.5 7),(EPoint 14.2 10.2));ELine $g $p @((EPoint 17.5 13),(EPoint 2.5 13));ELine $g $p @((EPoint 5.8 9.8),(EPoint 2.5 13),(EPoint 5.8 16.2))}
  'paused'{ECircle $g $p;ELine $g $p @((EPoint 7.6 6.1),(EPoint 7.6 13.9));ELine $g $p @((EPoint 12.4 6.1),(EPoint 12.4 13.9))}
  'synced'{ECircle $g $p;ELine $g $p @((EPoint 5.8 10),(EPoint 9 13.1),(EPoint 14.2 7.6))}
  'waiting-upload'{ECircle $g $p;ELine $g $p @((EPoint 10 5.8),(EPoint 10 10),(EPoint 13.5 11.9))}
  'offline'{ECircle $g $p;ELine $g $p @((EPoint 6.8 13.2),(EPoint 13.2 6.8))}
  default{throw 'unknown Explorer state'}
 }
 }finally{$p.Dispose();$g.Dispose()}
 $im=[Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb);$t=[Drawing.Graphics]::FromImage($im);$t.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic;$t.DrawImage($big,0,0,$Size,$Size);$t.Dispose();$big.Dispose();return $im
}

# Processor glyphs use the four independently reviewed transparent 24-unit shapes.
# They are assets only: their existence does not mean a particular file is transformed.
function New-ProcessorIcon([string]$Kind,[int]$Size) {
    if ($Kind -notin @('crypt','compress','pack','preview','decrypt-error')) { throw "Unknown processor icon: $Kind" }
    if ($Size -notin @(16,20,24,28,32,40,48,64,128,256)) { throw "Unsupported icon size: $Size" }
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
            'decrypt-error' {Set-ExplorerBounds $g $canvas 3 2 18 20}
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
            'decrypt-error' {
                $lockPen=Pen ([Drawing.ColorTranslator]::FromHtml('#D13438')) 2.1
                $dotBrush=[Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml('#D13438'))
                $cutPen=Pen ([Drawing.Color]::White) 4.4
                $slashPen=Pen ([Drawing.ColorTranslator]::FromHtml('#C42B1C')) 2.4
                $arch=[Drawing.Drawing2D.GraphicsPath]::new()
                try{
                    & $box $g $lockPen 6 10 12 10 2
                    $arch.AddLine(8,10,8,7);$arch.AddArc(8,3,8,8,180,180);$arch.AddLine(16,7,16,10)
                    $g.DrawPath($lockPen,$arch)
                    $g.FillEllipse($dotBrush,[single]10.9,[single]13.9,[single]2.2,[single]2.2)
                    $g.DrawLine($cutPen,[single]3.5,[single]3.5,[single]20.5,[single]20.5)
                    $g.DrawLine($slashPen,[single]3.5,[single]3.5,[single]20.5,[single]20.5)
                }finally{
                    $arch.Dispose()
                    $slashPen.Dispose()
                    $cutPen.Dispose()
                    $dotBrush.Dispose()
                    $lockPen.Dispose()
                }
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

function Assert-CloudBounds([Drawing.Bitmap]$Image,[string]$Name){
    $last=$Image.Width-1
    $left=$right=0
    for($i=0;$i -le $last;$i++){
        $left=[Math]::Max($left,$Image.GetPixel(0,$i).A)
        $right=[Math]::Max($right,$Image.GetPixel($last,$i).A)
    }
    if(!$left -or !$right){throw "Empty cloud icon lateral edge in $Name at $($Image.Width) px"}
    if($Image.GetPixel(0,0).A -or $Image.GetPixel($last,0).A -or
       $Image.GetPixel(0,$last).A -or $Image.GetPixel($last,$last).A){
        throw "Nontransparent cloud icon corner in $Name at $($Image.Width) px"
    }
    # For the master-rendered sizes only, the outermost columns are soft
    # shadow, never a crop through the opaque cloud shape. Keep the existing
    # small icon artwork and assert its lateral fit/corners independently.
    if($Image.Width -gt 24 -and ($left -gt 32 -or $right -gt 32)){
        throw "Hard cropped cloud icon edge in $Name at $($Image.Width) px"
    }
}
function Write-IconSet([string]$Name,[string]$Kind) {
    $sizes=@(16,20,24,28,32,40,48,64,128,256)
    $images=@()
    foreach($size in $sizes){
        $bitmap=if($Kind -eq 'app'){New-CloudIcon $size}elseif($Kind.StartsWith('state:')){New-StateIcon $Kind.Substring(6) $size}elseif($Kind.StartsWith('explorer:upload-')){New-UploadProgressIcon ([int]$Kind.Substring(16)) $size}elseif($Kind.StartsWith('explorer:')){New-ExplorerStateIcon $Kind.Substring(9) $size}elseif($Kind.StartsWith('processor:')){New-ProcessorIcon $Kind.Substring(10) $size}else{$verb=$Kind.Split(':');New-VerbIcon $size $verb[0] $verb[1]}
        $ms=[IO.MemoryStream]::new()
        try{
            if($Kind -eq 'app' -or $Kind.StartsWith('state:')){
                Assert-CloudBounds $bitmap $Name
            }elseif($Kind -match '^(explorer:|processor:)|:(light|dark)$'){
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
if($StateOnly){
    Write-IconSet 'cloudsync.ico' 'app'
    foreach($state in @('excluded','permanent-error','conflict','retry','syncing','paused','synced','offline')){
        Write-IconSet "state-$state.ico" "state:$state"
    }
    return
}
Write-IconSet 'cloudsync.ico' 'app'
if (-not $InstallerOnly) {
foreach($kind in @('exclude','include','history','mount','unmount','open','pin','preprocessor','conflict','reconcile','free-space','download-device','always-keep','junction','hardlink','symlink','toggle-compress','toggle-crypt','toggle-split','toggle-pack','toggle-preview')){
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
Write-IconSet "explorer-state-waiting-upload.ico" "explorer:waiting-upload"
foreach($step in 0..10){
    Write-IconSet "explorer-upload-$step.ico" "explorer:upload-$step"
}

foreach($processor in @('crypt','compress','pack','preview','decrypt-error')){
    Write-IconSet "processor-$processor.ico" "processor:$processor"
}

# Only reserve resource 245; actual split layout publication is not implemented.
& (Join-Path $PSScriptRoot 'make-large-file-split-icon.ps1') -OutputPath (Join-Path $OutputDirectory 'processor-large-file-split.ico')
& (Join-Path $PSScriptRoot 'make-index-folder-icon.ps1') -OutputDirectory $OutputDirectory -CloudAssetDirectory $PSScriptRoot -NoPreview -Role Index
& (Join-Path $PSScriptRoot 'make-index-folder-icon.ps1') -OutputDirectory $OutputDirectory -CloudAssetDirectory $PSScriptRoot -NoPreview -Role SyncRoot
}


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

if (-not $InstallerOnly) {
foreach ($size in 44,50,150) {
    $bitmap = New-CloudIcon $size
    try { $bitmap.Save((Join-Path $OutputDirectory "Logo$size.png"),[Drawing.Imaging.ImageFormat]::Png) }
    finally { $bitmap.Dispose() }
}
}

foreach ($v in $script:CloudIconBitmapCache.Values) { if ($null -ne $v) { $v.Dispose() } }
