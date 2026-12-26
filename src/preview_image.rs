//! Bounded pixel-only PNG/JPEG normalization after the existing source authorization.
use image::{DynamicImage, GenericImageView, ImageEncoder, ImageFormat, ImageReader, Limits};
use image::codecs::png::PngEncoder;
use image::imageops::FilterType;
use std::io::{self,Cursor,Write};
const MAX_INPUT_BYTES:usize=1024*1024;
const MAX_OUTPUT_BYTES:usize=1024*1024;
const MAX_DECODE_SIDE:u32=2048;
const MAX_DECODE_PIXELS:u64=4*1024*1024;
const MAX_DECODE_ALLOC:u64=32*1024*1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq)] pub(super) enum Failure{InvalidRequest,UnsupportedMime,InvalidImage,InputLimit,Dimensions,OutputLimit}
struct BoundedVec { bytes:Vec<u8>, exceeded:bool }
impl Write for BoundedVec {
    fn write(&mut self,b:&[u8])->io::Result<usize>{
        if b.len()>MAX_OUTPUT_BYTES.saturating_sub(self.bytes.len()){
            self.exceeded=true;
            return Err(io::Error::other("preview output limit"));
        }
        self.bytes.extend_from_slice(b);Ok(b.len())
    }
    fn flush(&mut self)->io::Result<()>{Ok(())}
}
fn fmt(mime:&str,bytes:&[u8])->Result<ImageFormat,Failure>{
    match mime {
        "image/png" if bytes.starts_with(b"\x89PNG\r\n\x1a\n")=>Ok(ImageFormat::Png),
        "image/jpeg" if bytes.starts_with(b"\xff\xd8\xff")=>Ok(ImageFormat::Jpeg),
        "image/png"|"image/jpeg"=>Err(Failure::InvalidImage),
        _=>Err(Failure::UnsupportedMime),
    }
}
fn limits()->Limits{
    let mut limit=Limits::default();
    limit.max_image_width=Some(MAX_DECODE_SIDE);
    limit.max_image_height=Some(MAX_DECODE_SIDE);
    limit.max_alloc=Some(MAX_DECODE_ALLOC);
    limit
}
fn sane_dims(w:u32,h:u32)->bool{
    w>0&&h>0&&w<=MAX_DECODE_SIDE&&h<=MAX_DECODE_SIDE&&(w as u64)*(h as u64)<=MAX_DECODE_PIXELS
}
fn decode(bytes:&[u8],format:ImageFormat)->Result<DynamicImage,Failure>{
    // Header inspection is only an early bound, never success evidence.
    let mut header=ImageReader::with_format(Cursor::new(bytes),format);header.limits(limits());
    let (w,h)=header.into_dimensions().map_err(|_|Failure::InvalidImage)?;
    if !sane_dims(w,h){return Err(Failure::Dimensions)}
    let mut reader=ImageReader::with_format(Cursor::new(bytes),format);reader.limits(limits());
    let img=reader.decode().map_err(|_|Failure::InvalidImage)?;
    let (actual_w,actual_h)=img.dimensions();
    if (actual_w,actual_h)!=(w,h)||!sane_dims(actual_w,actual_h){return Err(Failure::Dimensions)}
    Ok(img)
}

/// No file access or source permission changes. Called off async router threads.
pub(super) fn normalize_image(mime:&str, bytes:&[u8], edge:u32)->Result<(&'static str,Vec<u8>),Failure>{
    if !(16..=1024).contains(&edge){return Err(Failure::InvalidRequest)}
    if bytes.is_empty()||bytes.len()>MAX_INPUT_BYTES{return Err(Failure::InputLimit)}
    let mut img=decode(bytes,fmt(mime,bytes)?)?;
    // A decoded RGBA8 already has the exact bytes used by to_rgba8().
    // Keep the alpha decision before resize and preserve conversion for other formats.
    let transparent=img.color().has_alpha()&&match img.as_rgba8(){
        Some(raw)=>raw.pixels().any(|p|p[3]!=255),
        None=>img.to_rgba8().pixels().any(|p|p[3]!=255),
    };
    let (w,h)=img.dimensions();
    if w.max(h)>edge{img=img.resize(edge,edge,FilterType::Lanczos3);}
    let (width,height)=img.dimensions();
    if width==0||height==0||width.max(height)>edge||width>w||height>h{return Err(Failure::Dimensions)}
    let mut output=BoundedVec{bytes:Vec::new(),exceeded:false};
    if transparent {
        let raw=img.into_rgba8();
        PngEncoder::new(&mut output).write_image(raw.as_raw(),width,height,image::ExtendedColorType::Rgba8).map_err(|_|Failure::OutputLimit)?;
    } else {
        let raw=img.into_rgb8();
        let encoded=PngEncoder::new(&mut output).write_image(raw.as_raw(),width,height,image::ExtendedColorType::Rgb8);
        if encoded.is_err(){
            // Preserve the usual lossless PNG result. A fully opaque image
            // whose normalized PNG actually exceeded the byte limit can use
            // a fresh bounded JPEG encoding of the same normalized pixels.
            if !output.exceeded{return Err(Failure::OutputLimit)}
            let mut jpeg=BoundedVec{bytes:Vec::new(),exceeded:false};
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg,80)
                .encode(raw.as_raw(),width,height,image::ExtendedColorType::Rgb8).map_err(|_|Failure::OutputLimit)?;
            if jpeg.bytes.is_empty(){return Err(Failure::InvalidImage)}
            return Ok(("image/jpeg",jpeg.bytes))
        }
    }
    if output.bytes.is_empty(){return Err(Failure::InvalidImage)}
    Ok(("image/png",output.bytes))
}
#[cfg(test)] mod tests {
use super::*;
// Frozen pre-change algorithm as an independent byte-equivalence oracle.
fn normalize_image_before_copy_reduction(mime:&str, bytes:&[u8], edge:u32)->Result<(&'static str,Vec<u8>),Failure>{
    if !(16..=1024).contains(&edge){return Err(Failure::InvalidRequest)}
    if bytes.is_empty()||bytes.len()>MAX_INPUT_BYTES{return Err(Failure::InputLimit)}
    let mut img=decode(bytes,fmt(mime,bytes)?)?;
    let transparent=img.color().has_alpha()&&img.to_rgba8().pixels().any(|p|p[3]!=255);
    let (w,h)=img.dimensions();
    if w.max(h)>edge{img=img.resize(edge,edge,FilterType::Lanczos3);}
    let (width,height)=img.dimensions();
    if width==0||height==0||width.max(height)>edge||width>w||height>h{return Err(Failure::Dimensions)}
    let mut output=BoundedVec{bytes:Vec::new(),exceeded:false};
    if transparent {
        let raw=img.to_rgba8();
        PngEncoder::new(&mut output).write_image(raw.as_raw(),width,height,image::ExtendedColorType::Rgba8).map_err(|_|Failure::OutputLimit)?;
    } else {
        let raw=img.to_rgb8();
        let encoded=PngEncoder::new(&mut output).write_image(raw.as_raw(),width,height,image::ExtendedColorType::Rgb8);
        if encoded.is_err(){
            // Preserve the usual lossless PNG result. A fully opaque image
            // whose normalized PNG actually exceeded the byte limit can use
            // a fresh bounded JPEG encoding of the same normalized pixels.
            if !output.exceeded{return Err(Failure::OutputLimit)}
            let mut jpeg=BoundedVec{bytes:Vec::new(),exceeded:false};
            image::codecs::jpeg::JpegEncoder::new_with_quality(&mut jpeg,80)
                .encode(raw.as_raw(),width,height,image::ExtendedColorType::Rgb8).map_err(|_|Failure::OutputLimit)?;
            if jpeg.bytes.is_empty(){return Err(Failure::InvalidImage)}
            return Ok(("image/jpeg",jpeg.bytes))
        }
    }
    if output.bytes.is_empty(){return Err(Failure::InvalidImage)}
    Ok(("image/png",output.bytes))
}
#[test] fn normalize_consumed_buffers_match_copy_reference_bytes(){
    let (w,h)=(73,49);
    let fixtures=[
        DynamicImage::ImageRgb8(image::RgbImage::from_fn(w,h,|x,y|image::Rgb([x as u8,y as u8,80]))),
        DynamicImage::ImageRgba8(image::RgbaImage::from_fn(w,h,|x,y|image::Rgba([x as u8,y as u8,80,255]))),
        DynamicImage::ImageRgba8(image::RgbaImage::from_fn(w,h,|x,y|image::Rgba([x as u8,y as u8,80,if x<35{10}else{255}]))),
        DynamicImage::ImageLumaA8(image::GrayAlphaImage::from_fn(w,h,|x,y|image::LumaA([(x+y)as u8,if x<35{20}else{255}]))),
        DynamicImage::ImageRgba16(image::ImageBuffer::from_fn(w,h,|x,y|image::Rgba([(x*311)as u16,(y*401)as u16,20000,if x<35{128}else{65534}]))),
        DynamicImage::ImageLumaA16(image::ImageBuffer::from_fn(w,h,|x,y|image::LumaA([((x+y)*300)as u16,if x<35{32768}else{65535}]))),
    ];
    for (i,fixture) in fixtures.iter().enumerate(){
        let mut input=Cursor::new(Vec::new());fixture.write_to(&mut input,ImageFormat::Png).unwrap();let input=input.into_inner();
        let decoded=decode(&input,ImageFormat::Png).unwrap();assert_eq!(decoded.color(),fixture.color(),"case {i} must exercise exact decoded pixel format");
        for edge in [32,128]{
            let expected=normalize_image_before_copy_reduction("image/png",&input,edge).unwrap();
            let actual=normalize_image("image/png",&input,edge).unwrap();
            assert_eq!(actual,expected,"case {i} edge {edge} encoded bytes");
            assert_eq!(image::load_from_memory(&actual.1).unwrap().dimensions(),if edge==128{(w,h)}else{(32,21)});
        }
    }
}

fn png(w:u32,h:u32)->Vec<u8>{let im=image::RgbaImage::from_fn(w,h,|x,y|image::Rgba([(x%256) as u8,(y%256) as u8,80,if x<128{10}else{255}]));let mut bytes=Vec::new();PngEncoder::new(&mut bytes).write_image(im.as_raw(),w,h,image::ExtendedColorType::Rgba8).unwrap();bytes}
#[test] fn real_png_bound_and_alpha(){let (mime,out)=normalize_image("image/png",&png(256,144),128).unwrap();assert_eq!(mime,"image/png");let im=image::load_from_memory(&out).unwrap();assert_eq!(im.dimensions(),(128,72));assert!(im.to_rgba8().pixels().any(|p|p[3]<255));}
#[test] fn real_max_edge_1024(){let (_,out)=normalize_image("image/png",&png(1200,600),1024).unwrap();assert_eq!(image::load_from_memory(&out).unwrap().dimensions(),(1024,512));assert!(out.len()<=MAX_OUTPUT_BYTES);}
#[test] fn no_upscale(){let (_,out)=normalize_image("image/png",&png(32,24),256).unwrap();assert_eq!(image::load_from_memory(&out).unwrap().dimensions(),(32,24));}
#[test] fn rejects_non_image_and_mime_mismatch(){assert_eq!(normalize_image("image/png",b"\x89PNG\r\n\x1a\n",128).unwrap_err(),Failure::InvalidImage);assert_eq!(normalize_image("image/jpeg",&png(32,24),128).unwrap_err(),Failure::InvalidImage);}
#[test] fn opaque_jpeg_png_overflow_falls_back_to_bounded_jpeg(){
    let mut seed=0x9e3779b9u32;
    let im=image::RgbImage::from_fn(800,800,|_,_|{
        seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;
        image::Rgb([seed as u8,(seed>>8) as u8,(seed>>16) as u8])
    });
    let mut input=Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut input,75).encode(im.as_raw(),800,800,image::ExtendedColorType::Rgb8).unwrap();
    assert!(input.len()<=MAX_INPUT_BYTES);
    let decoded=decode(&input,ImageFormat::Jpeg).unwrap().to_rgb8();
    let mut png=BoundedVec{bytes:Vec::new(),exceeded:false};
    assert!(PngEncoder::new(&mut png).write_image(decoded.as_raw(),800,800,image::ExtendedColorType::Rgb8).is_err());
    assert!(png.exceeded,"must exercise actual PNG byte cap, not another failure");
    let (mime,out)=normalize_image("image/jpeg",&input,1024).unwrap();
    let (reference_mime,reference)=normalize_image_before_copy_reduction("image/jpeg",&input,1024).unwrap();
    assert_eq!(mime,reference_mime);assert_eq!(out,reference);
    assert_eq!(mime,"image/jpeg");assert!(out.len()<=MAX_OUTPUT_BYTES);
    assert_eq!(image::guess_format(&out).unwrap(),ImageFormat::Jpeg);
    assert_eq!(image::load_from_memory(&out).unwrap().dimensions(),(800,800));
}
#[test] fn real_jpeg_decode(){let img=image::RgbImage::from_fn(256,144,|x,y|image::Rgb([x as u8,y as u8,80]));let mut bytes=Vec::new();image::codecs::jpeg::JpegEncoder::new_with_quality(&mut bytes,85).encode(img.as_raw(),256,144,image::ExtendedColorType::Rgb8).unwrap();let (mime,out)=normalize_image("image/jpeg",&bytes,128).unwrap();assert_eq!(mime,"image/png");assert_eq!(image::load_from_memory(&out).unwrap().dimensions(),(128,72));}
}
