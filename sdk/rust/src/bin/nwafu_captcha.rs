//! Standalone NWAFU CAS slider-captcha solver CLI.
//!
//! Distribution: built from the same `wps365-sdk` crate as the automatic
//! login, so the solver ships with the SDK binary and can also be invoked by
//! other integrations (Go/Java) that want to solve a challenge themselves.
//!
//! Input is either the JSON returned by `GET /authserver/common/openSliderCaptcha.htl`
//! (`--open-json <file|->`) or the two decoded image files (`--big <jpg> --small <png>`).
//! Output is one JSON object: target coordinates, `moveLength`, track samples,
//! the encrypted `sign` form field and the recommended wait in milliseconds.
//!
//! Usage:
//!   nwafu-captcha --open-json challenge.json
//!   nwafu-captcha --big bigImage.jpg --small smallImage.png
//!
//! It performs no network I/O; the caller posts `sign` itself.

use anyhow::{bail, Context, Result};
use base64::Engine;
use wps365_sdk::captcha::{solve_slider_challenge, SliderChallenge};

fn usage() -> ! {
    eprintln!("usage: nwafu-captcha (--open-json <challenge.json|-> | --big <bigImage.jpg> --small <smallImage.png>)");
    std::process::exit(2);
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut open_json: Option<String> = None;
    let mut big_path: Option<String> = None;
    let mut small_path: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "-h" | "--help" => usage(),
            "--open-json" => {
                index += 1;
                open_json = Some(args.get(index).context("--open-json needs a path")?.clone());
            }
            "--big" => {
                index += 1;
                big_path = Some(args.get(index).context("--big needs a path")?.clone());
            }
            "--small" => {
                index += 1;
                small_path = Some(args.get(index).context("--small needs a path")?.clone());
            }
            other => bail!("unknown argument {other:?}"),
        }
        index += 1;
    }

    let challenge: SliderChallenge = if let Some(path) = open_json {
        let text = if path == "-" {
            let mut buffer = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut buffer)?;
            buffer
        } else {
            std::fs::read_to_string(&path).with_context(|| format!("read {path}"))?
        };
        serde_json::from_str(&text).context("parse openSliderCaptcha JSON")?
    } else {
        let (Some(big), Some(small)) = (big_path, small_path) else { usage() };
        let big_bytes = std::fs::read(&big).with_context(|| format!("read {big}"))?;
        let small_bytes = std::fs::read(&small).with_context(|| format!("read {small}"))?;
        SliderChallenge {
            big_image: base64::engine::general_purpose::STANDARD.encode(big_bytes),
            small_image: base64::engine::general_purpose::STANDARD.encode(small_bytes),
            tag_width: 0,
            y_height: 0,
        }
    };

    let solution = solve_slider_challenge(&challenge)?;
    let output = serde_json::json!({
        "target": {
            "x": solution.target.x,
            "y": solution.target.y,
            "big_width": solution.target.big_width,
            "big_height": solution.target.big_height,
            "small_width": solution.target.small_width,
            "small_height": solution.target.small_height,
            "piece_width": solution.target.piece_width,
            "piece_height": solution.target.piece_height,
            "score": solution.target.score,
        },
        "moveLength": solution.target.move_length,
        "canvasLength": solution.payload.canvas_length,
        "tracks": solution.payload.tracks,
        "payload": solution.payload_json,
        "sign": solution.sign,
        "waitMs": solution.wait_ms,
    });
    println!("{}", serde_json::to_string(&output)?);
    Ok(())
}
