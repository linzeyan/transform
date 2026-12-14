use std::io::Cursor;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use image::imageops::{self, FilterType};
use image::{DynamicImage, ImageFormat, Rgb, RgbImage};
use qrcode::{Color, EcLevel, QrCode};

use crate::qr_read;

const QUIET: usize = 4;
const LOGO_MIN: f64 = 0.1;
const LOGO_MAX: f64 = 0.3;

pub(crate) struct Style<'a> {
    pub dark: [u8; 3],
    pub light: [u8; 3],
    pub corners: [u8; 3],
    pub logo: Option<&'a [u8]>,
    pub logo_size: f64,
}

pub(crate) struct Drawn {
    pub data_base64: String,
    pub mime: &'static str,
    pub size: u32,
    pub reads_back: bool,
    pub contrast: f64,
    pub light_on_dark: bool,
}

pub(crate) fn parse_hex(raw: Option<&str>, fallback: [u8; 3]) -> Result<[u8; 3], String> {
    let Some(raw) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(fallback);
    };
    let hex = raw.strip_prefix('#').unwrap_or(raw);
    if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("colour must be #rrggbb, got {raw}"));
    }
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).expect("checked hex");
    Ok([byte(0), byte(2), byte(4)])
}

struct Layout {
    modules: Vec<bool>,
    n: usize,
    plate: Option<(usize, usize)>,
}

impl Layout {
    fn new(code: &QrCode, logo_size: Option<f64>) -> Self {
        let n = code.width();
        let modules = code
            .to_colors()
            .into_iter()
            .map(|c| c == Color::Dark)
            .collect();
        let plate = logo_size.map(|size| {
            let mut side = (n as f64 * size.clamp(LOGO_MIN, LOGO_MAX)).round() as usize;
            if side % 2 != n % 2 {
                side += 1;
            }
            ((n - side) / 2, side)
        });
        Layout { modules, n, plate }
    }

    fn total(&self) -> usize {
        self.n + 2 * QUIET
    }

    fn under_plate(&self, x: usize, y: usize) -> bool {
        self.plate
            .is_some_and(|(at, side)| (at..at + side).contains(&x) && (at..at + side).contains(&y))
    }

    fn in_finder(&self, x: usize, y: usize) -> bool {
        let n = self.n;
        (x < 7 && y < 7) || (x >= n - 7 && y < 7) || (x < 7 && y >= n - 7)
    }

    fn dark(&self, x: usize, y: usize) -> Option<bool> {
        if self.under_plate(x, y) {
            return None;
        }
        self.modules[y * self.n + x].then(|| self.in_finder(x, y))
    }
}

pub(crate) fn draw(
    content: &str,
    ecc: EcLevel,
    format: &str,
    target_size: u32,
    style: &Style,
) -> Result<Drawn, String> {
    let code = QrCode::with_error_correction_level(content.as_bytes(), ecc)
        .map_err(|err| format!("invalid QR content: {err}"))?;
    let logo = style
        .logo
        .map(|bytes| {
            image::load_from_memory(bytes).map_err(|err| format!("couldn't read the logo: {err}"))
        })
        .transpose()?;
    let layout = Layout::new(&code, logo.as_ref().map(|_| style.logo_size));
    let bitmap = draw_bitmap(&layout, target_size, style, logo.as_ref());
    let reads_back = qr_read::read_codes(&DynamicImage::ImageRgb8(bitmap.clone()).to_luma8())
        .codes
        .iter()
        .any(|c| c.payload == content);

    let (bytes, mime, size) = match format {
        "svg" => (
            draw_svg(&layout, target_size, style).into_bytes(),
            "image/svg+xml",
            target_size,
        ),
        _ => {
            let (fmt, mime) = match format {
                "png" => (ImageFormat::Png, "image/png"),
                "jpg" | "jpeg" => (ImageFormat::Jpeg, "image/jpeg"),
                "webp" => (ImageFormat::WebP, "image/webp"),
                _ => return Err("format must be png, jpg, svg, or webp".into()),
            };
            let mut buffer = Vec::new();
            DynamicImage::ImageRgb8(bitmap.clone())
                .write_to(&mut Cursor::new(&mut buffer), fmt)
                .map_err(|err| format!("encode image failed: {err}"))?;
            (buffer, mime, bitmap.width())
        }
    };
    let contrast =
        contrast_ratio(style.dark, style.light).min(contrast_ratio(style.corners, style.light));
    Ok(Drawn {
        data_base64: STANDARD.encode(bytes),
        mime,
        size,
        reads_back,
        contrast,
        light_on_dark: luminance(style.dark) > luminance(style.light),
    })
}

fn draw_bitmap(
    layout: &Layout,
    target_size: u32,
    style: &Style,
    logo: Option<&DynamicImage>,
) -> RgbImage {
    let unit = (target_size as usize / layout.total()).max(1);
    let side = target_size.max((unit * layout.total()) as u32);
    let margin = (side as usize - unit * layout.total()) / 2;
    let at = |module: usize| (margin + (module + QUIET) * unit) as u32;
    let mut img = RgbImage::from_pixel(side, side, Rgb(style.light));
    for y in 0..layout.n {
        for x in 0..layout.n {
            let Some(corner) = layout.dark(x, y) else {
                continue;
            };
            let colour = Rgb(if corner { style.corners } else { style.dark });
            for py in 0..unit {
                for px in 0..unit {
                    img.put_pixel(at(x) + px as u32, at(y) + py as u32, colour);
                }
            }
        }
    }
    if let (Some(logo), Some((first, plate))) = (logo, layout.plate) {
        let inner = ((plate - 1) * unit) as u32;
        let fitted = logo.resize(inner, inner, FilterType::Lanczos3).to_rgba8();
        let centre = at(first) + (plate * unit) as u32 / 2;
        let (ox, oy) = (centre - fitted.width() / 2, centre - fitted.height() / 2);
        let mut backdrop =
            imageops::crop_imm(&img, ox, oy, fitted.width(), fitted.height()).to_image();
        for (bx, by, px) in backdrop.enumerate_pixels_mut() {
            let src = fitted.get_pixel(bx, by).0;
            let a = src[3] as u32;
            for (dst, &value) in px.0.iter_mut().zip(&src[..3]) {
                *dst = ((value as u32 * a + *dst as u32 * (255 - a)) / 255) as u8;
            }
        }
        imageops::replace(&mut img, &backdrop, ox as i64, oy as i64);
    }
    img
}

fn draw_svg(layout: &Layout, target_size: u32, style: &Style) -> String {
    let hex = |c: [u8; 3]| format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2]);
    let mut dots = String::new();
    let mut corners = String::new();
    for y in 0..layout.n {
        for x in 0..layout.n {
            if let Some(corner) = layout.dark(x, y) {
                let path = if corner { &mut corners } else { &mut dots };
                path.push_str(&format!("M{} {}h1v1h-1z", x + QUIET, y + QUIET));
            }
        }
    }
    let total = layout.total();
    let mut svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{target_size}" height="{target_size}" viewBox="0 0 {total} {total}" shape-rendering="crispEdges"><rect width="{total}" height="{total}" fill="{}"/><path fill="{}" d="{dots}"/><path fill="{}" d="{corners}"/>"#,
        hex(style.light),
        hex(style.dark),
        hex(style.corners),
    );
    if let (Some(bytes), Some((at, plate))) = (style.logo, layout.plate) {
        let mime = match image::guess_format(bytes) {
            Ok(ImageFormat::Jpeg) => "image/jpeg",
            Ok(ImageFormat::WebP) => "image/webp",
            _ => "image/png",
        };
        let (x, side) = ((at + QUIET) as f64 + 0.5, plate as f64 - 1.0);
        svg.push_str(&format!(
            r#"<image x="{x}" y="{x}" width="{side}" height="{side}" href="data:{mime};base64,{}"/>"#,
            STANDARD.encode(bytes)
        ));
    }
    svg.push_str("</svg>");
    svg
}

fn luminance(c: [u8; 3]) -> f64 {
    let lin = |v: u8| {
        let v = v as f64 / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(c[0]) + 0.7152 * lin(c[1]) + 0.0722 * lin(c[2])
}

fn contrast_ratio(a: [u8; 3], b: [u8; 3]) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}
