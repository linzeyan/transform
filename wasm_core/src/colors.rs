//! Colour: a colour in every notation CSS has, its shades, and how well two of them contrast.
use ::color::{
    AlphaColor, ColorSpace, DisplayP3, Hsl, Hwb, Lab, Lch, Oklab, Oklch, OpaqueColor, Srgb,
    parse_color,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[derive(Serialize)]
struct Reading {
    /// Without the alpha, for a picker that has none.
    hex: String,
    notations: Vec<(&'static str, String)>,
    /// sRGB cannot show it, so HEX, RGB, HSL and HWB are of the closest colour it can.
    clipped: bool,
    shades: Vec<Shade>,
}

#[derive(Serialize)]
struct Shade {
    step: u16,
    hex: String,
    /// The colour itself, in the place its lightness gives it.
    own: bool,
}

/// How light each step is, and how much of the chroma it keeps, in OKLCH.
const STEPS: [(u16, f32, f32); 11] = [
    (50, 0.975, 0.12),
    (100, 0.94, 0.25),
    (200, 0.885, 0.48),
    (300, 0.81, 0.75),
    (400, 0.72, 0.95),
    (500, 0.635, 1.0),
    (600, 0.555, 1.0),
    (700, 0.48, 0.92),
    (800, 0.41, 0.8),
    (900, 0.35, 0.66),
    (950, 0.26, 0.5),
];

/// Any colour CSS can write, in all its other notations.
#[wasm_bindgen]
pub fn read_color(text: &str) -> Result<JsValue, JsValue> {
    let reading = read(text).map_err(|err| JsValue::from_str(&err))?;
    serde_wasm_bindgen::to_value(&reading).map_err(|err| JsValue::from_str(&err.to_string()))
}

/// The WCAG 2 contrast ratio of `text` on `back`, from 1 to 21, as an 8-bit screen shows them.
#[wasm_bindgen]
pub fn color_contrast(text: &str, back: &str) -> Result<f64, JsValue> {
    contrast(text, back).map_err(|err| JsValue::from_str(&err))
}

fn parse(text: &str) -> Result<AlphaColor<Oklab>, String> {
    let text = text.trim().trim_end_matches(';');
    let digits = text.strip_prefix("0x").unwrap_or(text);
    let bare = matches!(digits.len(), 3 | 4 | 6 | 8)
        && digits.bytes().all(|byte| byte.is_ascii_hexdigit());
    let parsed = if bare {
        parse_color(&format!("#{digits}"))
    } else {
        parse_color(text)
    };
    let color = parsed.map_err(|_| "Not a colour CSS can read".to_string())?;
    // Oklab holds every colour CSS has, so nothing is cut off on the way through it.
    Ok(color.to_alpha_color::<Oklab>())
}

fn read(text: &str) -> Result<Reading, String> {
    let color = parse(text)?;
    let (opaque, alpha) = color.split();
    let (shown, clipped) = fit(opaque);
    let hex = hex(shown);
    let written = if alpha < 1.0 {
        format!("{hex}{:02x}", (alpha * 255.0).round() as u8)
    } else {
        hex.clone()
    };
    let [red, green, blue] = bytes(shown);
    let [hue, saturation, lightness] = in_space::<Hsl>(shown);
    let [_, whiteness, blackness] = in_space::<Hwb>(shown);
    let hue = if saturation < 0.05 { 0.0 } else { hue };
    let percent = |value: f32| format!("{}%", number(value, 1));
    let polar = |name, [light, chroma, hue]: [f32; 3], places: (usize, usize), grey: f32| {
        let hue = if chroma < grey { 0.0 } else { hue };
        let parts = [
            number(light, places.0),
            number(chroma, places.1),
            number(hue, 2),
        ];
        function(name, &parts, alpha)
    };
    let flat = |name, parts: [f32; 3], places: usize| {
        function(name, &parts.map(|part| number(part, places)), alpha)
    };
    let p3 = in_space::<DisplayP3>(opaque).map(|part| number(part, 4));
    Ok(Reading {
        notations: vec![
            ("HEX", written),
            (
                "RGB",
                function(
                    "rgb",
                    &[red, green, blue].map(|part| part.to_string()),
                    alpha,
                ),
            ),
            (
                "HSL",
                function(
                    "hsl",
                    &[number(hue, 1), percent(saturation), percent(lightness)],
                    alpha,
                ),
            ),
            (
                "HWB",
                function(
                    "hwb",
                    &[number(hue, 1), percent(whiteness), percent(blackness)],
                    alpha,
                ),
            ),
            (
                "OKLCH",
                polar("oklch", in_space::<Oklch>(opaque), (5, 5), 0.0002),
            ),
            ("OKLAB", flat("oklab", in_space::<Oklab>(opaque), 5)),
            ("LCH", polar("lch", in_space::<Lch>(opaque), (2, 2), 0.02)),
            ("LAB", flat("lab", in_space::<Lab>(opaque), 2)),
            (
                "Display P3",
                function(
                    "color",
                    &[
                        format!("display-p3 {}", p3[0]),
                        p3[1].clone(),
                        p3[2].clone(),
                    ],
                    alpha,
                ),
            ),
        ],
        shades: shades(opaque, &hex),
        hex,
        clipped,
    })
}

fn in_space<CS: ColorSpace>(color: OpaqueColor<Oklab>) -> [f32; 3] {
    color.convert::<CS>().components
}

fn bytes(color: OpaqueColor<Oklab>) -> [u8; 3] {
    let shown = color.convert::<Srgb>().to_rgba8();
    [shown.r, shown.g, shown.b]
}

fn hex(color: OpaqueColor<Oklab>) -> String {
    let [red, green, blue] = bytes(color);
    format!("#{red:02x}{green:02x}{blue:02x}")
}

fn function(name: &str, parts: &[String; 3], alpha: f32) -> String {
    let parts = parts.join(" ");
    if alpha < 1.0 {
        format!("{name}({parts} / {}%)", number(alpha * 100.0, 1))
    } else {
        format!("{name}({parts})")
    }
}

/// Without the zeros at the end, and without `-0`.
fn number(value: f32, places: usize) -> String {
    let text = format!("{value:.places$}");
    let text = match text.contains('.') {
        true => text.trim_end_matches('0').trim_end_matches('.'),
        false => &text,
    };
    if text == "-0" {
        "0".into()
    } else {
        text.into()
    }
}

/// The closest colour sRGB has: as light, of the same hue, only less vivid.
fn fit(color: OpaqueColor<Oklab>) -> (OpaqueColor<Oklab>, bool) {
    // Half a step of 8 bits: rounding brings it back.
    let fits = |color: OpaqueColor<Oklab>| {
        let parts = in_space::<Srgb>(color);
        parts.iter().all(|part| (-0.002..=1.002).contains(part))
    };
    if fits(color) {
        return (color, false);
    }
    let [light, a, b] = color.components;
    let with_chroma = |share: f32| OpaqueColor::new([light.clamp(0.0, 1.0), a * share, b * share]);
    let (mut inside, mut outside) = (0.0_f32, 1.0_f32);
    while outside - inside > 0.0005 {
        let middle = f32::midpoint(inside, outside);
        if fits(with_chroma(middle)) {
            inside = middle;
        } else {
            outside = middle;
        }
    }
    (with_chroma(inside), true)
}

fn shades(color: OpaqueColor<Oklab>, own_hex: &str) -> Vec<Shade> {
    let [light, chroma, hue] = in_space::<Oklch>(color);
    let gap = |index: &usize| (STEPS[*index].1 - light).abs();
    let closest = (0..STEPS.len())
        .min_by(|a, b| gap(a).total_cmp(&gap(b)))
        .unwrap_or_default();
    // The colour keeps its own chroma in its own place, and the others are measured from there.
    let full = chroma / STEPS[closest].2;
    STEPS
        .iter()
        .enumerate()
        .map(|(index, &(step, light, share))| {
            let own = index == closest;
            let made = OpaqueColor::<Oklch>::new([light, (full * share).min(0.4), hue]);
            Shade {
                step,
                hex: if own {
                    own_hex.to_string()
                } else {
                    hex(fit(made.convert()).0)
                },
                own,
            }
        })
        .collect()
}

fn contrast(text: &str, back: &str) -> Result<f64, String> {
    // A see-through colour is judged as it looks: over what is behind it, over white at last.
    let over = |color: AlphaColor<Oklab>, under: [f64; 3]| {
        let (opaque, alpha) = color.split();
        let top = bytes(fit(opaque).0);
        let alpha = f64::from(alpha.clamp(0.0, 1.0));
        std::array::from_fn(|i| (f64::from(top[i]) * alpha + under[i] * (1.0 - alpha)).round())
    };
    let back = over(parse(back)?, [255.0; 3]);
    let text = over(parse(text)?, back);
    let (text, back) = (luminance(text), luminance(back));
    Ok((text.max(back) + 0.05) / (text.min(back) + 0.05))
}

/// WCAG 2 relative luminance.
fn luminance(bytes: [f64; 3]) -> f64 {
    let [red, green, blue] = bytes.map(|byte| {
        let part = byte / 255.0;
        if part <= 0.04045 {
            part / 12.92
        } else {
            ((part + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * red + 0.7152 * green + 0.0722 * blue
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notation(text: &str, name: &str) -> String {
        let reading = read(text).unwrap();
        let found = reading.notations.iter().find(|(label, _)| *label == name);
        found.unwrap().1.clone()
    }

    /// The values ColorAide gives, another implementation of CSS Color 4.
    #[test]
    fn every_notation_of_one_colour() {
        for (name, expected) in [
            ("HEX", "#7aa2f7"),
            ("RGB", "rgb(122 162 247)"),
            ("HSL", "hsl(220.8 88.7% 72.4%)"),
            ("HWB", "hwb(220.8 47.8% 3.1%)"),
        ] {
            assert_eq!(notation("#7aa2f7", name), expected);
        }
    }

    /// What is printed is pasted into a stylesheet: it has to be the same colour there.
    #[test]
    fn every_notation_reads_back_as_the_same_colour() {
        for red in (0..=255).step_by(51) {
            for green in (0..=255).step_by(51) {
                for blue in (0..=255).step_by(17) {
                    let hex = format!("#{red:02x}{green:02x}{blue:02x}");
                    let reading = read(&hex).unwrap();
                    assert!(!reading.clipped, "{hex}");
                    for (name, text) in reading.notations {
                        assert_eq!(read(&text).unwrap().hex, hex, "{name}: {text}");
                    }
                }
            }
        }
    }

    #[test]
    fn alpha_is_kept_in_every_notation() {
        assert_eq!(notation("#7aa2f780", "HEX"), "#7aa2f780");
        assert_eq!(notation("#7aa2f780", "RGB"), "rgb(122 162 247 / 50.2%)");
        for (name, text) in read("rgb(1 2 3 / 25%)").unwrap().notations {
            if name != "HEX" {
                assert_eq!(notation(&text, "RGB"), "rgb(1 2 3 / 25%)", "{name}");
            }
        }
    }

    #[test]
    fn reads_what_people_paste() {
        for text in ["7AA2F7", "0x7aa2f7", " #7aa2f7; ", "rgb(122, 162, 247)"] {
            assert_eq!(read(text).unwrap().hex, "#7aa2f7", "{text}");
        }
        assert_eq!(read("RebeccaPurple").unwrap().hex, "#663399");
        assert_eq!(read("#fff").unwrap().hex, "#ffffff");
        for text in ["", "blurple", "#12345", "rgb(1 2)"] {
            assert_eq!(
                read(text).err().unwrap(),
                "Not a colour CSS can read",
                "{text}"
            );
        }
    }

    #[test]
    fn grey_has_no_hue() {
        assert_eq!(notation("#808080", "HSL"), "hsl(0 0% 50.2%)");
        assert!(notation("#808080", "OKLCH").ends_with(" 0 0)"));
        assert!(notation("#808080", "LCH").ends_with(" 0 0)"));
    }

    /// Display P3's green is more vivid than sRGB can show: the closest one is no other hue.
    #[test]
    fn a_colour_outside_srgb_says_so() {
        let reading = read("color(display-p3 0 1 0)").unwrap();
        assert!(reading.clipped);
        let hue = |text: &str| in_space::<Oklch>(parse(text).unwrap().split().0)[2];
        assert!((hue(&reading.hex) - hue("color(display-p3 0 1 0)")).abs() < 2.0);
        assert_eq!(
            notation("color(display-p3 0 1 0)", "Display P3"),
            "color(display-p3 0 1 0)"
        );
    }

    #[test]
    fn shades_run_from_light_to_dark_through_the_colour() {
        for text in [
            "#7aa2f7",
            "#ff0000",
            "#ffff00",
            "#123",
            "#fff",
            "#000",
            "oklch(0.7 0.3 150)",
        ] {
            let reading = read(text).unwrap();
            let own: Vec<_> = reading.shades.iter().filter(|shade| shade.own).collect();
            assert_eq!(own.len(), 1, "{text}");
            assert_eq!(own[0].hex, reading.hex, "{text}");
            let lights: Vec<f64> = reading
                .shades
                .iter()
                .filter(|shade| !shade.own)
                .map(|shade| contrast(&shade.hex, "#000").unwrap())
                .collect();
            assert!(
                lights.windows(2).all(|two| two[0] > two[1]),
                "{text}: {lights:?}"
            );
        }
    }

    /// The examples of WCAG 2.2, Understanding SC 1.4.3, and its two ends.
    #[test]
    fn contrast_is_wcags() {
        let ratio = |text, back| (contrast(text, back).unwrap() * 100.0).round() / 100.0;
        assert_eq!(ratio("#000", "#fff"), 21.0);
        assert_eq!(ratio("#fff", "#fff"), 1.0);
        assert_eq!(ratio("#777", "#fff"), 4.48);
        assert_eq!(ratio("#767676", "#fff"), 4.54);
        assert_eq!(ratio("#fff", "#777"), 4.48);
        assert_eq!(ratio("rgb(0 0 0 / 50%)", "#fff"), ratio("#808080", "#fff"));
    }
}
