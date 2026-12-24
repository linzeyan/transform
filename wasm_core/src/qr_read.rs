use image::imageops::{self, FilterType};
use image::{GenericImage, GrayImage, Luma};
use rqrr::{MetaData, PreparedImage};

use crate::qr_sheet::Sheet;

const MAX_REGIONS: usize = 8;
const SCAN_LONG_SIDE: u32 = 1024;
const BLOCK: u32 = 16;
const ATTEMPTS: [(u32, f32, usize, bool); 8] = [
    (600, 0.0, 0, false),
    (600, 3.0, 2, false),
    (600, 0.0, 0, true),
    (600, 3.0, 2, true),
    (900, 5.0, 2, false),
    (400, 3.0, 2, false),
    (600, 5.0, 2, false),
    (900, 8.0, 2, false),
];

#[derive(Debug, Clone)]
pub(crate) struct ReadCode {
    pub payload: String,
    pub meta: MetaData,
    rect: Rect,
}

#[derive(Debug, Default)]
pub(crate) struct ReadOutcome {
    pub codes: Vec<ReadCode>,
    pub unreadable: usize,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Rect {
    x0: f64,
    y0: f64,
    x1: f64,
    y1: f64,
}

impl Rect {
    fn from_points(points: impl IntoIterator<Item = (f64, f64)>) -> Self {
        let mut r = Rect {
            x0: f64::MAX,
            y0: f64::MAX,
            x1: f64::MIN,
            y1: f64::MIN,
        };
        for (x, y) in points {
            r.x0 = r.x0.min(x);
            r.y0 = r.y0.min(y);
            r.x1 = r.x1.max(x);
            r.y1 = r.y1.max(y);
        }
        r
    }

    fn center(&self) -> (f64, f64) {
        ((self.x0 + self.x1) / 2.0, (self.y0 + self.y1) / 2.0)
    }

    fn contains(&self, (x, y): (f64, f64)) -> bool {
        x >= self.x0 && x <= self.x1 && y >= self.y0 && y <= self.y1
    }
}

pub(crate) fn read_codes(image: &GrayImage) -> ReadOutcome {
    let mut outcome = ReadOutcome::default();
    let mut unread = Vec::new();
    for (rect, decoded) in decode_grids(Sheet::prepare(image)) {
        match decoded {
            Some((meta, payload)) => outcome.codes.push(ReadCode {
                payload,
                meta,
                rect,
            }),
            None => unread.push(rect),
        }
    }

    let mut regions = unread.clone();
    regions.extend(textured_regions(image));
    let mut tried: Vec<Rect> = Vec::new();
    for region in regions {
        if tried.len() >= MAX_REGIONS {
            break;
        }
        if !outcome.covers(region) && !tried.iter().any(|t| t.contains(region.center())) {
            tried.push(region);
        }
    }
    let (quick, thorough) = ATTEMPTS.split_at(4);
    for region in &tried {
        outcome.add(read_region(image, *region, quick));
    }
    let nothing_read = outcome.codes.is_empty();
    for region in &tried {
        if (nothing_read || unread.contains(region)) && !outcome.covers(*region) {
            outcome.add(read_region(image, *region, thorough));
        }
    }

    outcome.unreadable = unread.iter().filter(|r| !outcome.covers(**r)).count();
    outcome
}

impl ReadOutcome {
    fn covers(&self, region: Rect) -> bool {
        self.codes.iter().any(|c| c.rect.contains(region.center()))
    }

    fn add(&mut self, codes: Vec<ReadCode>) {
        for code in codes {
            if !self.covers(code.rect) {
                self.codes.push(code);
            }
        }
    }
}

fn decode_grids<S: GenericImage<Pixel = Luma<u8>> + Clone>(
    mut prepared: PreparedImage<S>,
) -> Vec<(Rect, Option<(MetaData, String)>)> {
    prepared
        .detect_grids()
        .into_iter()
        .map(|grid| {
            let rect = Rect::from_points(grid.bounds.iter().map(|p| (p.x as f64, p.y as f64)));
            (rect, grid.decode().ok())
        })
        .collect()
}

fn read_region(
    image: &GrayImage,
    region: Rect,
    attempts: &[(u32, f32, usize, bool)],
) -> Vec<ReadCode> {
    let (w, h) = (image.width() as f64, image.height() as f64);
    let pad = (region.x1 - region.x0).max(region.y1 - region.y0) * 0.25;
    let x0 = (region.x0 - pad).max(0.0).floor();
    let y0 = (region.y0 - pad).max(0.0).floor();
    let x1 = (region.x1 + pad).min(w).ceil();
    let y1 = (region.y1 + pad).min(h).ceil();
    let (cw, ch) = ((x1 - x0) as u32, (y1 - y0) as u32);
    if cw < 21 || ch < 21 {
        return Vec::new();
    }
    let crop = imageops::crop_imm(image, x0 as u32, y0 as u32, cw, ch).to_image();
    let mut sized: Vec<(u32, f64, GrayImage)> = Vec::new();
    for &(long, sigma, passes, invert) in attempts {
        let (scale, resized) = match sized.iter().find(|(l, _, _)| *l == long) {
            Some((_, scale, img)) => (*scale, img.clone()),
            None => {
                let scale = long as f64 / cw.max(ch) as f64;
                let img = imageops::resize(
                    &crop,
                    ((cw as f64 * scale).round() as u32).max(1),
                    ((ch as f64 * scale).round() as u32).max(1),
                    if scale > 1.0 {
                        FilterType::CatmullRom
                    } else {
                        FilterType::Triangle
                    },
                );
                sized.push((long, scale, img.clone()));
                (scale, img)
            }
        };
        let mut source = resized;
        for _ in 0..passes {
            source = imageops::unsharpen(&source, sigma, 0);
        }
        let prepared = PreparedImage::without_preparation(local_threshold(&source, invert));
        let codes: Vec<ReadCode> = decode_grids(prepared)
            .into_iter()
            .filter_map(|(rect, decoded)| {
                let (meta, payload) = decoded?;
                let back = |v: f64, origin: f64| v / scale + origin;
                Some(ReadCode {
                    payload,
                    meta,
                    rect: Rect {
                        x0: back(rect.x0, x0),
                        y0: back(rect.y0, y0),
                        x1: back(rect.x1, x0),
                        y1: back(rect.y1, y0),
                    },
                })
            })
            .collect();
        if !codes.is_empty() {
            return codes;
        }
    }
    Vec::new()
}

fn local_threshold(image: &GrayImage, invert: bool) -> GrayImage {
    let (w, h) = (image.width() as usize, image.height() as usize);
    let mut integral = vec![0u64; (w + 1) * (h + 1)];
    for y in 0..h {
        let mut row = 0u64;
        for x in 0..w {
            row += image.get_pixel(x as u32, y as u32).0[0] as u64;
            integral[(y + 1) * (w + 1) + x + 1] = integral[y * (w + 1) + x + 1] + row;
        }
    }
    let r = (w.max(h) / 8).max(4);
    GrayImage::from_fn(w as u32, h as u32, |x, y| {
        let (x, y) = (x as usize, y as usize);
        let (xa, ya) = (x.saturating_sub(r), y.saturating_sub(r));
        let (xb, yb) = ((x + r + 1).min(w), (y + r + 1).min(h));
        let sum = integral[yb * (w + 1) + xb] + integral[ya * (w + 1) + xa]
            - integral[ya * (w + 1) + xb]
            - integral[yb * (w + 1) + xa];
        let mean = sum as f64 / ((xb - xa) * (yb - ya)) as f64;
        let v = image.get_pixel(x as u32, y as u32).0[0] as f64;
        let dark = v < mean * 0.97;
        Luma([u8::from(dark != invert)])
    })
}

fn textured_regions(image: &GrayImage) -> Vec<Rect> {
    let (small, scale) = shrink(image, SCAN_LONG_SIDE);
    let (bw, bh) = (small.width() / BLOCK, small.height() / BLOCK);
    if bw < 2 || bh < 2 {
        return Vec::new();
    }
    let mut scores = vec![0f64; (bw * bh) as usize];
    for by in 0..bh {
        for bx in 0..bw {
            let (mut gx, mut gy) = (0u32, 0u32);
            for y in by * BLOCK..(by + 1) * BLOCK - 1 {
                for x in bx * BLOCK..(bx + 1) * BLOCK - 1 {
                    let v = small.get_pixel(x, y).0[0] as i32;
                    gx += (small.get_pixel(x + 1, y).0[0] as i32 - v).unsigned_abs();
                    gy += (small.get_pixel(x, y + 1).0[0] as i32 - v).unsigned_abs();
                }
            }
            scores[(by * bw + bx) as usize] = gx.min(gy) as f64 / (BLOCK * BLOCK) as f64;
        }
    }
    let mut sorted = scores.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let p98 = sorted[(sorted.len() - 1) * 98 / 100];
    let cut = (p98 * 0.35).max(3.0);

    let mut label = vec![usize::MAX; scores.len()];
    let mut regions = Vec::new();
    for start in 0..scores.len() {
        if scores[start] < cut || label[start] != usize::MAX {
            continue;
        }
        let id = regions.len();
        let mut stack = vec![start];
        label[start] = id;
        let (mut x0, mut y0, mut x1, mut y1) = (u32::MAX, u32::MAX, 0, 0);
        let (mut count, mut total) = (0u32, 0f64);
        while let Some(i) = stack.pop() {
            let (x, y) = (i as u32 % bw, i as u32 / bw);
            (x0, y0, x1, y1) = (x0.min(x), y0.min(y), x1.max(x), y1.max(y));
            count += 1;
            total += scores[i];
            for (dx, dy) in [
                (-1i32, -1i32),
                (0, -1),
                (1, -1),
                (-1, 0),
                (1, 0),
                (-1, 1),
                (0, 1),
                (1, 1),
            ] {
                let (nx, ny) = (x as i32 + dx, y as i32 + dy);
                if nx < 0 || ny < 0 || nx >= bw as i32 || ny >= bh as i32 {
                    continue;
                }
                let n = (ny as u32 * bw + nx as u32) as usize;
                if label[n] == usize::MAX && scores[n] >= cut {
                    label[n] = id;
                    stack.push(n);
                }
            }
        }
        regions.push((x0, y0, x1, y1, count, total));
    }

    let mut candidates: Vec<(f64, Rect)> = regions
        .into_iter()
        .filter_map(|(x0, y0, x1, y1, count, total)| {
            let (w, h) = (x1 - x0 + 1, y1 - y0 + 1);
            let fill = count as f64 / (w * h) as f64;
            if w.min(h) < 2 || w.max(h) > 3 * w.min(h) || fill < 0.35 {
                return None;
            }
            let px = |b: u32| (b * BLOCK) as f64 / scale;
            Some((
                total,
                Rect {
                    x0: px(x0),
                    y0: px(y0),
                    x1: px(x1 + 1),
                    y1: px(y1 + 1),
                },
            ))
        })
        .collect();
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0));
    candidates.into_iter().map(|(_, r)| r).collect()
}

fn shrink(image: &GrayImage, long_side: u32) -> (GrayImage, f64) {
    let long = image.width().max(image.height());
    if long <= long_side {
        return (image.clone(), 1.0);
    }
    let scale = long_side as f64 / long as f64;
    let small = imageops::resize(
        image,
        ((image.width() as f64 * scale).round() as u32).max(1),
        ((image.height() as f64 * scale).round() as u32).max(1),
        FilterType::Triangle,
    );
    (small, scale)
}
