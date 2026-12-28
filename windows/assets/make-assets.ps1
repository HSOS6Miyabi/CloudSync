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
function New-CloudIcon([int]$Size) {
    # Use the same 24-unit design at all sizes, with one arrow at 16 and 20 px.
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
    'syncing' {StateCircle $g '#1664AE';StateStroke $g '#FFFFFF' 1.48 @((StatePoint 5.08 7.81),(StatePoint 14.45 7.81));StateStroke $g '#FFFFFF' 1.48 @((StatePoint 11.8 5.16),(StatePoint 14.45 7.81),(StatePoint 11.8 10.47));StateStroke $g '#FFFFFF' 1.48 @((StatePoint 14.92 12.19),(StatePoint 5.55 12.19));StateStroke $g '#FFFFFF' 1.48 @((StatePoint 8.2 9.53),(StatePoint 5.55 12.19),(StatePoint 8.2 14.84))}
    'paused' {StateCircle $g '#6D7786';StateStroke $g '#FFFFFF' 2.2 @((StatePoint 7.2 6.1),(StatePoint 7.2 13.9));StateStroke $g '#FFFFFF' 2.2 @((StatePoint 12.8 6.1),(StatePoint 12.8 13.9))}
    'synced' {StateCircle $g '#16764C';StateStroke $g '#FFFFFF' 2 @((StatePoint 5.9 10),(StatePoint 8.9 13),(StatePoint 14 7.5))}
    'offline' {StateCircle $g '#6D7786';StateStroke $g '#FFFFFF' 2.1 @((StatePoint 6.8 13.2),(StatePoint 13.2 6.8))}
    default {throw 'unknown state'}
  }
  $g.Dispose()
  $r=[Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $t=[Drawing.Graphics]::FromImage($r);$t.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic;$t.DrawImage($bmp,0,0,$Size,$Size);$t.Dispose();$bmp.Dispose();return $r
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
