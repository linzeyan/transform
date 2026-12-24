use image::{GenericImage, GenericImageView, GrayImage, Luma};
use rqrr::PreparedImage;
use std::cell::Cell;
use std::collections::BTreeSet;
use std::rc::Rc;

const WHITE: u8 = 0;
const BLACK: u8 = 1;
const RULED_OUT: u8 = 4;
const MAX_SKEW: f64 = 2.5;
const MAX_COSINE: f64 = 0.71;
const MAX_SIDE: f64 = 30.0;

pub(crate) struct Sheet {
    pixels: GrayImage,
    scanning: Rc<Cell<bool>>,
}

impl Sheet {
    pub(crate) fn prepare(image: &GrayImage) -> PreparedImage<Sheet> {
        let binary = PreparedImage::prepare(image.clone());
        let mut pixels = GrayImage::from_fn(image.width(), image.height(), |x, y| {
            let white = binary.get_pixel_at(x as usize, y as usize) == WHITE;
            Luma([if white { WHITE } else { BLACK }])
        });
        drop(binary);
        rule_out(&mut pixels);
        let scanning = Rc::new(Cell::new(false));
        let prepared = PreparedImage::without_preparation(Sheet {
            pixels,
            scanning: scanning.clone(),
        });
        scanning.set(true);
        prepared
    }
}

#[derive(Clone, Copy)]
struct Run {
    start: u32,
    end: u32,
    label: u32,
}

#[derive(Default)]
struct Blobs {
    parent: Vec<u32>,
    area: Vec<u32>,
    seed: Vec<(u32, u32)>,
}

impl Blobs {
    fn add(&mut self, seed: (u32, u32)) -> u32 {
        let label = self.parent.len() as u32;
        self.parent.push(label);
        self.area.push(0);
        self.seed.push(seed);
        label
    }

    fn root(&mut self, mut label: u32) -> u32 {
        while self.parent[label as usize] != label {
            let up = self.parent[self.parent[label as usize] as usize];
            self.parent[label as usize] = up;
            label = up;
        }
        label
    }

    fn join(&mut self, a: u32, b: u32) -> u32 {
        let (a, b) = (self.root(a), self.root(b));
        let (keep, gone) = (a.min(b), a.max(b));
        if keep != gone {
            self.parent[gone as usize] = keep;
            self.area[keep as usize] += self.area[gone as usize];
        }
        keep
    }
}

fn rule_out(pixels: &mut GrayImage) {
    let width = pixels.width();
    let mut blobs = Blobs::default();
    let mut hits: Vec<[u32; 3]> = Vec::new();
    let (mut above, mut row): (Vec<Run>, Vec<Run>) = (Vec::new(), Vec::new());
    for (y, line) in pixels.as_raw().chunks_exact(width as usize).enumerate() {
        row.clear();
        let mut reach = 0;
        let mut x = 0;
        while let Some(skip) = line[x..].iter().position(|&v| v == BLACK) {
            let start = x + skip;
            let end = line[start..]
                .iter()
                .position(|&v| v == WHITE)
                .map_or(line.len(), |len| start + len);
            let (from, to) = (start as u32, end as u32);
            while reach < above.len() && above[reach].end <= from {
                reach += 1;
            }
            let mut label = None;
            for touching in above[reach..].iter().take_while(|r| r.start < to) {
                label = Some(match label {
                    Some(label) => blobs.join(label, touching.label),
                    None => blobs.root(touching.label),
                });
            }
            let label = label.unwrap_or_else(|| blobs.add((from, y as u32)));
            blobs.area[label as usize] += to - from;
            row.push(Run {
                start: from,
                end: to,
                label,
            });
            if let [.., left, stone, right] = row[..]
                && looks_like_finder(left, stone, right)
            {
                hits.push([left.label, stone.label, right.label]);
            }
            x = end;
        }
        std::mem::swap(&mut above, &mut row);
    }

    let mut finders = BTreeSet::new();
    for hit in hits {
        let [left, stone, right] = hit.map(|label| blobs.root(label));
        let share = blobs.area[stone as usize] as u64 * 100 / blobs.area[right as usize] as u64;
        if left == right && right != stone && 10 < share && share < 70 {
            finders.insert(right);
        }
    }
    let (seeds, rings): (Vec<_>, Vec<_>) = finders
        .into_iter()
        .map(|ring| {
            let seed = blobs.seed[ring as usize];
            (seed, repaint(pixels, seed, BLACK, RULED_OUT))
        })
        .unzip();
    for ring in corners_of_a_code(&rings) {
        repaint(pixels, seeds[ring], RULED_OUT, BLACK);
    }
}

fn corners_of_a_code(rings: &[Bounds]) -> BTreeSet<usize> {
    let mut corners = BTreeSet::new();
    for (i, corner) in rings.iter().enumerate() {
        let sides: Vec<(usize, f64, f64)> = rings
            .iter()
            .enumerate()
            .filter(|&(j, _)| j != i)
            .filter_map(|(j, other)| {
                let (dx, dy) = corner.side_to(other)?;
                Some((j, dx, dy))
            })
            .collect();
        for (n, &(j, ax, ay)) in sides.iter().enumerate() {
            for &(k, bx, by) in &sides[n + 1..] {
                let (a, b) = (ax.hypot(ay), bx.hypot(by));
                let square = (ax * bx + ay * by).abs() <= a * b * MAX_COSINE;
                if square && a.max(b) <= a.min(b) * MAX_SKEW {
                    corners.extend([i, j, k]);
                }
            }
        }
    }
    corners
}

fn looks_like_finder(left: Run, stone: Run, right: Run) -> bool {
    let runs = [
        left.end - left.start,
        stone.start - left.end,
        stone.end - stone.start,
        right.start - stone.end,
        right.end - right.start,
    ];
    let module = (runs[0] + runs[1] + runs[3] + runs[4]) / 4;
    let slack = module * 3 / 4;
    runs.iter()
        .zip([1, 1, 3, 1, 1])
        .all(|(&run, modules)| (modules * module - slack..=modules * module + slack).contains(&run))
}

struct Bounds {
    x: (usize, usize),
    y: (usize, usize),
}

impl Bounds {
    fn size(&self) -> f64 {
        (self.x.1 - self.x.0).max(self.y.1 - self.y.0) as f64
    }

    fn side_to(&self, other: &Bounds) -> Option<(f64, f64)> {
        let (small, large) = (self.size().min(other.size()), self.size().max(other.size()));
        let middle = |(from, to): (usize, usize)| (from + to) as f64 / 2.0;
        let dx = middle(other.x) - middle(self.x);
        let dy = middle(other.y) - middle(self.y);
        let plausible =
            large <= small * MAX_SKEW && (small..=large * MAX_SIDE).contains(&dx.hypot(dy));
        plausible.then_some((dx, dy))
    }
}

fn repaint(pixels: &mut GrayImage, seed: (u32, u32), from: u8, to: u8) -> Bounds {
    let (width, height) = (pixels.width() as usize, pixels.height() as usize);
    let raw: &mut [u8] = pixels;
    let seed = (seed.0 as usize, seed.1 as usize);
    let mut bounds = Bounds {
        x: (seed.0, seed.0),
        y: (seed.1, seed.1),
    };
    let mut queue = vec![seed];
    while let Some((x, y)) = queue.pop() {
        let line = &mut raw[y * width..(y + 1) * width];
        if line[x] != from {
            continue;
        }
        let start = line[..x]
            .iter()
            .rposition(|&v| v != from)
            .map_or(0, |i| i + 1);
        let end = line[x..]
            .iter()
            .position(|&v| v != from)
            .map_or(width, |len| x + len);
        line[start..end].fill(to);
        bounds.x = (bounds.x.0.min(start), bounds.x.1.max(end));
        bounds.y = (bounds.y.0.min(y), bounds.y.1.max(y + 1));
        for next in [y.checked_sub(1), Some(y + 1).filter(|&n| n < height)]
            .into_iter()
            .flatten()
        {
            let line = &raw[next * width..(next + 1) * width];
            queue.extend(
                (start..end)
                    .filter(|&i| line[i] == from && (i == start || line[i - 1] != from))
                    .map(|i| (i, next)),
            );
        }
    }
    bounds
}

impl Clone for Sheet {
    fn clone(&self) -> Self {
        self.scanning.set(false);
        Sheet {
            pixels: self.pixels.clone(),
            scanning: self.scanning.clone(),
        }
    }
}

impl GenericImageView for Sheet {
    type Pixel = Luma<u8>;

    fn dimensions(&self) -> (u32, u32) {
        self.pixels.dimensions()
    }

    fn get_pixel(&self, x: u32, y: u32) -> Luma<u8> {
        let pixel = *self.pixels.get_pixel(x, y);
        if pixel.0[0] == RULED_OUT && !self.scanning.get() {
            return Luma([BLACK]);
        }
        pixel
    }
}

impl GenericImage for Sheet {
    fn get_pixel_mut(&mut self, x: u32, y: u32) -> &mut Luma<u8> {
        self.pixels.get_pixel_mut(x, y)
    }

    fn put_pixel(&mut self, x: u32, y: u32, pixel: Luma<u8>) {
        self.pixels.put_pixel(x, y, pixel);
    }

    fn blend_pixel(&mut self, x: u32, y: u32, pixel: Luma<u8>) {
        self.pixels.put_pixel(x, y, pixel);
    }
}
