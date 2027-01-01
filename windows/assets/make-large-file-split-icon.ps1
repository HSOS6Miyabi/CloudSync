param([Parameter(Mandatory=$true)][string]$OutputPath)
# Resource only. Exact 24-unit reviewed SVG; no policy or Shell publication.
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Drawing
$OutputPath=[IO.Path]::GetFullPath($OutputPath)
if((Split-Path -Leaf $OutputPath) -cne 'processor-large-file-split.ico'){throw 'Unexpected split icon resource name'}
$sizes=@(16,20,24,28,32,40,48,64,128,256)
function New-SplitGlyph([int]$Size){
    $scale=$Size*6
    $big=$graphics=$pen=$upper=$lower=$target=$image=$null
    $returned=$false
    try {
        $big=[Drawing.Bitmap]::new($scale,$scale,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $graphics=[Drawing.Graphics]::FromImage($big)
        $graphics.Clear([Drawing.Color]::Transparent)
        $graphics.SmoothingMode=[Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $graphics.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        if($Size -ge 64){
            # The reviewed outline's stroke extends .5..23.5 in the
            # 24-unit viewBox. Original large frames left a whole blank
            # 1/2/5px edge. Fit that geometry isotropically and keep just
            # half a raster pixel for its antialiased stroke.
            $margin=[single](23.0*0.5/($Size-1))
            $fit=[single]($scale/(23.0+2*$margin))
            $graphics.ScaleTransform($fit,$fit)
            $graphics.TranslateTransform([single](-0.5+$margin),[single](-0.5+$margin))
        }else{
            $graphics.ScaleTransform([single]($scale/24.0),[single]($scale/24.0))
        }
        $pen=[Drawing.Pen]::new([Drawing.ColorTranslator]::FromHtml('#627FAD'),[single]2.0)
        $pen.StartCap=[Drawing.Drawing2D.LineCap]::Round
        $pen.EndCap=[Drawing.Drawing2D.LineCap]::Round
        $pen.LineJoin=[Drawing.Drawing2D.LineJoin]::Round
        # One document sliced diagonally: two separate closed outlines.
        # Path extrema 1.5..22.5 and radius 1.0 leave a positive 0.5-unit vector margin.
        $upper=[Drawing.Drawing2D.GraphicsPath]::new()
        $upper.AddPolygon([Drawing.PointF[]]@(
            [Drawing.PointF]::new(1.5,16),[Drawing.PointF]::new(1.5,1.5),
            [Drawing.PointF]::new(15.5,1.5),[Drawing.PointF]::new(22.5,8.5)))
        $graphics.DrawPath($pen,$upper)
        $graphics.DrawLines($pen,[Drawing.PointF[]]@(
            [Drawing.PointF]::new(15.5,1.5),[Drawing.PointF]::new(15.5,8.5),
            [Drawing.PointF]::new(22.5,8.5)))
        $lower=[Drawing.Drawing2D.GraphicsPath]::new()
        $lower.AddPolygon([Drawing.PointF[]]@(
            [Drawing.PointF]::new(1.5,21),[Drawing.PointF]::new(22.5,13.5),
            [Drawing.PointF]::new(22.5,22.5),[Drawing.PointF]::new(1.5,22.5)))
        $graphics.DrawPath($pen,$lower)
        $image=[Drawing.Bitmap]::new($Size,$Size,[Drawing.Imaging.PixelFormat]::Format32bppArgb)
        $target=[Drawing.Graphics]::FromImage($image);$target.Clear([Drawing.Color]::Transparent)
        $target.InterpolationMode=[Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $target.PixelOffsetMode=[Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $target.DrawImage($big,0,0,$Size,$Size);$returned=$true;return $image
    }finally{
        foreach($object in @($target,$lower,$upper,$pen,$graphics,$big)){if($null-ne$object){$object.Dispose()}}
        if(!$returned-and$null-ne$image){$image.Dispose()}
    }
}
function Assert-SplitFrame([Drawing.Bitmap]$Image,[int]$Size){
    if($Image.Width-ne$Size-or$Image.Height-ne$Size){throw "Wrong decoded split icon size $Size"}
    # Transparent margins, centered outline, two distinct pieces. At 16 px the
    # antialiased gap may carry a faint fringe; cap it at 25% coverage.
    $ink=0;$upper=0;$lower=0;$minX=$Size;$minY=$Size;$maxX=-1;$maxY=-1
    for($y=0;$y-lt$Size;$y++){
        for($x=0;$x-lt$Size;$x++){
            $a=$Image.GetPixel($x,$y).A
            if($a-gt32){
                $ink++;$minX=[Math]::Min($minX,$x);$minY=[Math]::Min($minY,$y)
                $maxX=[Math]::Max($maxX,$x);$maxY=[Math]::Max($maxY,$y)
                if($y-lt($Size/2)){$upper++}else{$lower++}
            }
        }
    }
    # Strong-ink bounds occupy the canvas without a blank surrounding band.
    # Geometry itself has positive 0.5-unit margin: edge antialias coverage
    # at 16px is intended, but fully opaque edge pixels would suggest clipping.
    $limit=[Math]::Max(1,[int][Math]::Ceiling($Size*0.06))
    $edgeAlpha=0
    for($i=0;$i-lt$Size;$i++){
        foreach($a in @($Image.GetPixel($i,0).A,$Image.GetPixel($i,$Size-1).A,
                       $Image.GetPixel(0,$i).A,$Image.GetPixel($Size-1,$i).A)){
            $edgeAlpha=[Math]::Max($edgeAlpha,$a)
        }
    }
    $gapX=[int][Math]::Floor($Size*0.5)
    $gapY=[int][Math]::Floor($Size*14.5/24)
    if($upper-eq0-or$lower-eq0-or$ink-gt($Size*$Size*0.72)-or
       $minX-gt$limit-or$minY-gt$limit-or(($Size-1)-$maxX)-gt$limit-or(($Size-1)-$maxY)-gt$limit-or
       $edgeAlpha-gt224-or$Image.GetPixel($Size-1,0).A-ne0-or$Image.GetPixel($gapX,$gapY).A-gt32){
        throw "Split tight geometry size=$Size; ink=$ink bounds=$minX,$minY,$maxX,$maxY edgeAlpha=$edgeAlpha"
    }
    # Real decoded PNG must retain exactly two distinct strong-ink components
    # at all eight sizes (including 16px). No joined seam or floating speckles.
    $seen=[bool[]]::new($Size*$Size);$components=@()
    for($y=0;$y-lt$Size;$y++){
        for($x=0;$x-lt$Size;$x++){
            $i=$y*$Size+$x
            if($seen[$i]-or$Image.GetPixel($x,$y).A-lt128){continue}
            $queue=[Collections.Generic.Queue[int]]::new();$queue.Enqueue($i);$seen[$i]=$true;$count=0
            while($queue.Count){
                $at=$queue.Dequeue();$count++;$py=[int][Math]::Floor($at/$Size);$px=$at%$Size
                foreach($neighbor in @(@(($px-1),$py),@(($px+1),$py),@($px,($py-1)),@($px,($py+1)))){
                    $nx=$neighbor[0];$ny=$neighbor[1]
                    if($nx-lt0-or$nx-ge$Size-or$ny-lt0-or$ny-ge$Size){continue}
                    $ni=$ny*$Size+$nx
                    if(!$seen[$ni]-and$Image.GetPixel($nx,$ny).A-ge128){$seen[$ni]=$true;$queue.Enqueue($ni)}
                }
            }
            $components+=,$count
        }
    }
    if($components.Count-ne2-or$components[0]-lt8-or$components[1]-lt8){
        throw "Split distinct pieces lost at $Size px: $($components -join ',')"
    }
}
# Decode actual finished ICO bytes, not only pre-encode bitmap objects.
function Assert-SplitIco([string]$Path){
    $file=[IO.File]::OpenRead($Path);$r=[IO.BinaryReader]::new($file)
    try{
        if($r.ReadUInt16()-ne0-or$r.ReadUInt16()-ne1-or$r.ReadUInt16()-ne$sizes.Count){throw 'Split ICO header'}
        $entries=@();$expectedOffset=6+16*$sizes.Count
        foreach($size in $sizes){
            $w=$r.ReadByte();$h=$r.ReadByte();$colors=$r.ReadByte();$reserved=$r.ReadByte()
            $planes=$r.ReadUInt16();$depth=$r.ReadUInt16();$length=$r.ReadUInt32();$offset=$r.ReadUInt32()
            if($w-ne($size%256)-or$h-ne($size%256)-or$colors-ne0-or$reserved-ne0-or$planes-ne1-or$depth-ne32-or
               $offset-ne$expectedOffset-or$length-lt8-or$length-gt65536-or([long]$offset+$length)-gt$file.Length){throw "Invalid split ICO entry $size"}
            $entries+=@{size=$size;offset=$offset;length=$length};$expectedOffset+=$length
        }
        if($expectedOffset-ne$file.Length){throw 'Unexpected trailing split ICO bytes'}
        foreach($entry in $entries){
            $file.Position=$entry.offset;$bytes=$r.ReadBytes($entry.length)
            if($bytes.Length-ne$entry.length-or[BitConverter]::ToString($bytes,0,8)-cne'89-50-4E-47-0D-0A-1A-0A'){throw 'Expected PNG frame'}
            $memory=[IO.MemoryStream]::new($bytes,$false)
            try{$decoded=[Drawing.Bitmap]::new($memory);try{Assert-SplitFrame $decoded $entry.size}finally{$decoded.Dispose()}}
            finally{$memory.Dispose()}
        }
    }finally{$r.Dispose();$file.Dispose()}
}
$frames=@()
foreach($size in $sizes){
    $image=New-SplitGlyph $size;$memory=[IO.MemoryStream]::new()
    try{Assert-SplitFrame $image $size;$image.Save($memory,[Drawing.Imaging.ImageFormat]::Png);$frames+=,$memory.ToArray()}
    finally{$memory.Dispose();$image.Dispose()}
}
$stream=[IO.File]::Create($OutputPath);$writer=[IO.BinaryWriter]::new($stream)
try{
    $writer.Write([uint16]0);$writer.Write([uint16]1);$writer.Write([uint16]$sizes.Count)
    $offset=6+16*$sizes.Count
    for($i=0;$i-lt$sizes.Count;$i++){
        $dimension=[byte]($sizes[$i]%256);$writer.Write($dimension);$writer.Write($dimension);$writer.Write([byte]0);$writer.Write([byte]0)
        $writer.Write([uint16]1);$writer.Write([uint16]32)
        $writer.Write([uint32]$frames[$i].Length);$writer.Write([uint32]$offset)
        $offset+=$frames[$i].Length
    }
    foreach($frame in $frames){$writer.Write([byte[]]$frame)}
}finally{$writer.Dispose();$stream.Dispose()}
Assert-SplitIco $OutputPath
