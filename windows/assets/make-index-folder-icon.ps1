param([Parameter(Mandatory=$true)][string]$OutputDirectory,[string]$CloudAssetDirectory,[switch]$NoPreview,[ValidateSet('Index','SyncRoot')][string]$Role='Index')
$ErrorActionPreference='Stop'
if($Role -eq 'SyncRoot'){
    $asset='sync-root-folder'; $backTop='#2079BD'; $backBottom='#09599D'; $frontTop='#B1DFFF'; $frontBottom='#459DE1'
}else{
    $asset='index-folder'; $backTop='#7653B9'; $backBottom='#50328B'; $frontTop='#BD9AEF'; $frontBottom='#825FC4'
}
if([string]::IsNullOrWhiteSpace($CloudAssetDirectory)){$CloudAssetDirectory=$PSScriptRoot}
Add-Type -AssemblyName System.Drawing
New-Item -ItemType Directory -Force $OutputDirectory | Out-Null
function C([string]$hex){[Drawing.ColorTranslator]::FromHtml($hex)}
function P([single]$x,[single]$y){[Drawing.PointF]::new($x,$y)}
function Gradient([Drawing.Drawing2D.GraphicsPath]$path,[string]$top,[string]$bottom,[Drawing.Graphics]$g){
    $brush=[Drawing.Drawing2D.LinearGradientBrush]::new($path.GetBounds(),(C $top),(C $bottom),[single]90)
    try{$g.FillPath($brush,$path)}finally{$brush.Dispose()}
}
function RoundRect([single]$x,[single]$y,[single]$w,[single]$h,[single]$r){
    $p=[Drawing.Drawing2D.GraphicsPath]::new();$d=2*$r
    $p.AddArc($x,$y,$d,$d,180,90);$p.AddArc($x+$w-$d,$y,$d,$d,270,90)
    $p.AddArc($x+$w-$d,$y+$h-$d,$d,$d,0,90);$p.AddArc($x,$y+$h-$d,$d,$d,90,90);$p.CloseFigure()
    return $p
}
$master=[Drawing.Bitmap]::new((Join-Path $CloudAssetDirectory 'cloudsync-icon-master.png'))
$small=[Drawing.Bitmap]::new((Join-Path $CloudAssetDirectory 'cloudsync-icon-small.png'))
$matrix=[Drawing.Imaging.ColorMatrix]::new()
$rows=@(@(.10,.10,.10,0,0),@(.16,.16,.16,0,0),@(.10,.10,.10,0,0),@(0,0,0,1,0),@(.67,.68,.70,0,1))
for($r=0;$r -lt 5;$r++){for($c=0;$c -lt 5;$c++){$matrix.("Matrix{0}{1}" -f $r,$c)=[single]$rows[$r][$c]}}
$attrs=[Drawing.Imaging.ImageAttributes]::new()
$attrs.SetWrapMode([Drawing.Drawing2D.WrapMode]::TileFlipXY);$attrs.SetColorMatrix($matrix)
function New-IndexFolder([int]$size){
    $bitmap=[Drawing.Bitmap]::new($size,$size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g=[Drawing.Graphics]::FromImage($bitmap);$g.Clear([Drawing.Color]::Transparent)
    $g.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    # Equal-aspect fit to the actual widest folder path (23.5 design
    # units); retain intrinsic vertical folder proportion, no fixed inset.
    $fit=[single](($size-0.5)/23.5)
    $origin=[single](($size-24*$fit)/2)
    $g.TranslateTransform($origin,$origin)
    $g.ScaleTransform($fit,$fit)
    # Fluent folder tab, one natural silhouette; full horizontal extent.
    $back=[Drawing.Drawing2D.GraphicsPath]::new()
    $back.StartFigure();$back.AddLine(.45,7.2,.45,3.3)
    $back.AddBezier(.45,3.3,.45,2.1,1.35,1.3,2.6,1.3)
    $back.AddLine(2.6,1.3,8.35,1.3)
    $back.AddBezier(8.35,1.3,9.0,1.3,9.5,1.55,10.0,2.13)
    $back.AddLine(10.0,2.13,11.65,4.02)
    $back.AddBezier(11.65,4.02,12.0,4.45,12.55,4.7,13.15,4.7)
    $back.AddLine(13.15,4.7,21.4,4.7)
    $back.AddBezier(21.4,4.7,22.64,4.7,23.55,5.65,23.55,6.85)
    $back.AddLine(23.55,6.85,23.55,20.45)
    $back.AddBezier(23.55,20.45,23.55,21.75,22.6,22.7,21.35,22.7)
    $back.AddLine(21.35,22.7,2.65,22.7)
    $back.AddBezier(2.65,22.7,1.35,22.7,.45,21.75,.45,20.45);$back.CloseFigure()
    $front=RoundRect .25 7.0 23.5 15.7 2.05
    try{
        Gradient $back $backTop $backBottom $g
        Gradient $front $frontTop $frontBottom $g
        # White blank brand cloud on the role-colored Fluent folder; no status glyph.
        $cloud=if($size -le 24){$small}else{$master}
        $dest=[Drawing.PointF[]]@((P 4.8 7.55),(P 19.2 7.55),(P 4.8 21.95))
        $g.DrawImage($cloud,$dest,[Drawing.RectangleF]::new(0,0,$cloud.Width,$cloud.Height),[Drawing.GraphicsUnit]::Pixel,$attrs)
    }finally{$front.Dispose();$back.Dispose();$g.Dispose()}
    return $bitmap
}
$sizes=@(16,20,24,28,32,40,48,64,128,256)
$pngs=@();$bitmaps=@{}
try{
    foreach($size in $sizes){
        $bmp=New-IndexFolder $size;$bitmaps[$size]=$bmp
        $ms=[IO.MemoryStream]::new()
        try{$bmp.Save($ms,[Drawing.Imaging.ImageFormat]::Png);$pngs+=,$ms.ToArray()}finally{$ms.Dispose()}
    }
    $stream=[IO.File]::Create((Join-Path $OutputDirectory "$asset.ico"));$writer=[IO.BinaryWriter]::new($stream)
    try{
        $writer.Write([uint16]0);$writer.Write([uint16]1);$writer.Write([uint16]$sizes.Count);$offset=6+16*$sizes.Count
        for($i=0;$i -lt $sizes.Count;$i++){
            $n=[byte]($sizes[$i]%256);$writer.Write($n);$writer.Write($n);$writer.Write([byte]0);$writer.Write([byte]0)
            $writer.Write([uint16]1);$writer.Write([uint16]32);$writer.Write([uint32]$pngs[$i].Length);$writer.Write([uint32]$offset);$offset+=$pngs[$i].Length
        }
        foreach($png in $pngs){$writer.Write([byte[]]$png)}
    }finally{$writer.Dispose();$stream.Dispose()}
    if(!$NoPreview){
    $panel=[Drawing.Bitmap]::new(1060,410,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g=[Drawing.Graphics]::FromImage($panel);$font=[Drawing.Font]::new('Segoe UI',12,[Drawing.FontStyle]::Regular)
    try{
        foreach($row in 0,1){
            $bg=[Drawing.SolidBrush]::new((C $(if($row -eq 0){'#F5F5F5'}else{'#222222'})))
            $fg=[Drawing.SolidBrush]::new((C $(if($row -eq 0){'#252525'}else{'#ECECEC'})))
            try{
                $g.FillRectangle($bg,0,$row*205,1060,205);$x=24
                foreach($size in @(16,20,24,32,48,64,128,256)){
                    $d=if($size -eq 256){128}else{$size};$y=$row*205+20+([int]((145-$d)/2))
                    $g.DrawImage($bitmaps[$size],[Drawing.Rectangle]::new($x,$y,$d,$d))
                    $g.DrawString($(if($size -eq 256){'256 to 128 preview'}else{"$($size)px"}),$font,$fg,$x,$row*205+168)
                    $x+=[Math]::Max(72,$d+25)
                }
            }finally{$bg.Dispose();$fg.Dispose()}
        }
        $panel.Save((Join-Path $OutputDirectory "$asset-preview.png"),[Drawing.Imaging.ImageFormat]::Png)
    }finally{$font.Dispose();$g.Dispose();$panel.Dispose()}
    }
    $audit=@()
    foreach($size in $sizes){
        $bmp=$bitmaps[$size];$l=$size;$r=-1;$t=$size;$b=-1;$halo=0
        for($y=0;$y -lt $size;$y++){for($x=0;$x -lt $size;$x++){
            $p=$bmp.GetPixel($x,$y)
            if($p.A -gt 0){$l=[Math]::Min($l,$x);$r=[Math]::Max($r,$x);$t=[Math]::Min($t,$y);$b=[Math]::Max($b,$y)}
            if($p.A -gt 0 -and $p.A -lt 245 -and $p.R -ge 242 -and $p.G -ge 242 -and $p.B -ge 242){$halo++}
        }}
        if($l -ne 0 -or $r -ne ($size-1) -or $halo -ne 0){throw "$asset contour or matte failed at $size px"}
        $audit+=@{size=$size;alphaBounds=@($l,$t,$r,$b);nearWhitePartialHalo=$halo;corners=@($bmp.GetPixel(0,0).A,$bmp.GetPixel(0,$size-1).A,$bmp.GetPixel($size-1,0).A,$bmp.GetPixel($size-1,$size-1).A)}
    }
    $audit|ConvertTo-Json -Depth 4|Set-Content (Join-Path $OutputDirectory "$asset-alpha.json") -Encoding utf8
}finally{foreach($bmp in $bitmaps.Values){$bmp.Dispose()};$attrs.Dispose();$master.Dispose();$small.Dispose()}
