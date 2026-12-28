//! The drawing: pictures laid over one another, each in its place, in whole numbers alone, so that every wallet shows the
//! same one. It takes pixels, since opening a stranger's file is for a program apart, and it goes there too: where a picture
//! lies is a stranger's word as much as the picture is.

use crate::table::{Place, TURN};

/// Most pixels a drawing is wide or high.
pub const DRAWN: u32 = 1024;
/// What a drawing's parts count to while it is made.
const FULL: u64 = 65_535;

/// A picture opened: rows of pixels, each red, green, blue and how solid it is, as PNG has them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pixels {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

impl Pixels {
    /// The picture of these pixels, if there are as many as its width and height say, each at most [`crate::SIDE`].
    #[must_use]
    pub fn new(width: u32, height: u32, rgba: Vec<u8>) -> Option<Self> {
        let sides = [width, height].iter().all(|side| (1..=crate::SIDE).contains(side));
        (sides && rgba.len() == width as usize * height as usize * 4).then_some(Self { width, height, rgba })
    }

    /// Its width and height.
    #[must_use]
    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Its pixels, row by row.
    #[must_use]
    pub fn rgba(&self) -> &[u8] {
        &self.rgba
    }

    /// Red, green, blue and how solid, or nothing beside the picture.
    fn at(&self, u: i64, v: i64) -> [u64; 4] {
        let inside = (0..i64::from(self.width)).contains(&u) && (0..i64::from(self.height)).contains(&v);
        let from = if inside { usize::try_from((v * i64::from(self.width) + u) * 4).ok() } else { None };
        from.map_or([0; 4], |from| std::array::from_fn(|n| self.rgba[from + n].into()))
    }
}

/// The drawing of this width and height, each at most [`DRAWN`], with `pictures` on it, the first at the bottom.
#[must_use]
pub fn draw(size: (u32, u32), pictures: &[(Pixels, Place)]) -> Option<Pixels> {
    let mut canvas = Canvas::new(size)?;
    pictures.iter().try_for_each(|(picture, place)| canvas.lay(picture, *place))?;
    canvas.pixels()
}

/// A drawing being made. Its pictures are laid on one at a time, so no two need be open together.
pub struct Canvas {
    width: u32,
    height: u32,
    /// How solid each pixel is comes last, and the colours are weighed with it.
    drawn: Vec<[u64; 4]>,
}

impl Canvas {
    /// One of this width and height, each at most [`DRAWN`], with nothing on it.
    #[must_use]
    pub fn new((width, height): (u32, u32)) -> Option<Self> {
        let sides = [width, height].iter().all(|side| (1..=DRAWN).contains(side));
        sides.then(|| Self { width, height, drawn: vec![[0; 4]; width as usize * height as usize] })
    }

    /// Lays `picture` in its place over what is there.
    pub fn lay(&mut self, picture: &Pixels, place: Place) -> Option<()> {
        let [across, down] = covers(picture, place, [self.width, self.height]);
        for y in down {
            for x in across.clone() {
                let over = seen(picture, place, [x, y]);
                let under = &mut self.drawn[usize::try_from(y * i64::from(self.width) + x).ok()?];
                *under = std::array::from_fn(|n| over[n] + near((FULL - over[3]) * under[n], FULL));
            }
        }
        Some(())
    }

    /// What is on it.
    #[must_use]
    pub fn pixels(self) -> Option<Pixels> {
        let shown = |[r, g, b, solid]: [u64; 4]| {
            let colour = |of| near(of * 255, solid.max(1));
            [colour(r), colour(g), colour(b), near(solid * 255, FULL)].map(|of| u8::try_from(of).unwrap_or(u8::MAX))
        };
        Pixels::new(self.width, self.height, self.drawn.into_iter().flat_map(shown).collect())
    }
}

/// The columns and rows of the drawing a picture in its place can touch.
fn covers(picture: &Pixels, place: Place, sides: [u32; 2]) -> [std::ops::Range<i64>; 2] {
    let [a, b, c, d] = place.turn;
    let (right, low) = (i64::from(picture.width), i64::from(picture.height));
    [(a, c, 0), (b, d, 1)].map(|(by_u, by_v, n)| {
        // Half a pixel around the picture is still coloured by its edge, which a pixel more at each end holds at 16 times.
        let ends = [0, by_u * right].map(|end| [end, end + by_v * low]).concat();
        let edge = i64::midpoint(by_u.abs(), by_v.abs());
        let from = ends.iter().min().unwrap_or(&0) - edge + place.at[n] * (TURN / 100);
        let to = ends.iter().max().unwrap_or(&0) + edge + place.at[n] * (TURN / 100);
        let side = i64::from(sides[n]);
        from.div_euclid(TURN).clamp(0, side)..(to.div_euclid(TURN) + 1).clamp(0, side)
    })
}

/// What is seen of the picture in the middle of a pixel of the drawing, between the four pixels of the picture around it. One
/// that is as large as it is drawn stays as it is.
fn seen(picture: &Pixels, place: Place, pixel: [i64; 2]) -> [u64; 4] {
    let ([a, b, c, d], area) = (place.turn, place.area());
    // The point less where the picture lies, in hundredths, and the way back from there into the picture, in 256ths.
    let from = [0, 1].map(|n| pixel[n] * 100 + 50 - place.at[n]);
    let back = |n: i64| (n * area.signum() * (TURN / 100 * 256)).div_euclid(area.abs()) - 128;
    let (across, down) = (back(d * from[0] - c * from[1]), back(a * from[1] - b * from[0]));
    let mut sum = [0; 4];
    for (one_down, one_across) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        let part = |of: i64, one| (if one == 1 { of & 255 } else { 256 - (of & 255) }).unsigned_abs();
        let [red, green, blue, solid] = picture.at((across >> 8) + one_across, (down >> 8) + one_down);
        let weight = part(across, one_across) * part(down, one_down) * solid;
        for (sum, of) in sum.iter_mut().zip([red, green, blue, 255]) {
            *sum += weight * of;
        }
    }
    // 65,536 parts, each up to 255 times 255.
    sum.map(|of| near(of * FULL, 65_536 * 255 * 255))
}

/// `of` divided by `by`, to the nearest.
fn near(of: u64, by: u64) -> u64 {
    (of + by / 2) / by
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A picture of every colour, partly clear.
    fn picture(width: u32, height: u32, from: usize) -> Pixels {
        let byte = |n: usize| u8::try_from((n * n * from + n * 7 + from) % 256).unwrap();
        Pixels::new(width, height, (0..width as usize * height as usize * 4).map(byte).collect()).unwrap()
    }

    fn one(turn: [i64; 4], at: [i64; 2]) -> Place {
        Place { turn, at }
    }

    #[test]
    fn a_picture_in_its_own_place_is_itself_and_covers_what_is_under_it() {
        let red = Pixels::new(2, 1, vec![255, 0, 0, 255, 9, 9, 9, 0]).unwrap();
        let blue = Pixels::new(2, 1, [0, 0, 255, 255].repeat(2)).unwrap();
        let place = one([TURN, 0, 0, TURN], [0, 0]);
        let drawn = draw((2, 1), &[(blue, place), (red, place)]).unwrap();
        assert_eq!(drawn.rgba, [255, 0, 0, 255, 0, 0, 255, 255]);
        let glass = Pixels::new(2, 1, vec![200, 7, 91, 3, 1, 254, 128, 130]).unwrap();
        assert_eq!(draw((2, 1), &[(glass.clone(), place)]), Some(glass));
    }

    #[test]
    fn a_drawing_keeps_its_bounds() {
        assert!(draw((DRAWN, 1), &[]).is_some_and(|drawn| drawn.rgba.iter().all(|of| *of == 0)));
        assert!(draw((DRAWN + 1, 1), &[]).is_none() && draw((0, 1), &[]).is_none());
        assert!(Pixels::new(2, 2, vec![0; 15]).is_none() && Pixels::new(crate::SIDE + 1, 1, vec![0; 8196]).is_none());
        // The largest of all in every corner of what a place may say, with the overflow checks on.
        let (large, small) = (picture(crate::SIDE, 1, 3), picture(1, crate::SIDE, 5));
        for turn in [[1_600_000; 4], [-1_600_000; 4], [6_250, 0, 0, 6_250], [0, -6_250, 6_250, 0]] {
            let turn = [turn[0], turn[1], turn[2], if turn[0] == turn[3] && turn[1] != 0 { -turn[3] } else { turn[3] }];
            for at in [[1_638_400, -1_638_400], [-1_638_400, 1_638_400], [0, 0], [-1_638_400, -1_638_400]] {
                let place = one(turn, at);
                assert!(draw((DRAWN, 3), &[(large.clone(), place), (small.clone(), place)]).is_some());
            }
        }
    }

    /// Drawn by another program from the words of `docs/nfts.md`, in Python's whole numbers.
    #[test]
    fn another_program_draws_the_same() {
        for (what, size, pictures, name) in DRAWINGS {
            let pictures: Vec<_> = pictures
                .iter()
                .map(|((width, height, from), turn, at)| (picture(*width, *height, *from), one(*turn, *at)))
                .collect();
            assert_eq!(login::hex(&crate::name(draw(size, &pictures).unwrap().rgba()).unwrap()), name, "{what}");
        }
    }

    /// A picture's width, height and what fills it, and its place.
    type Laid = ((u32, u32, usize), [i64; 4], [i64; 2]);
    /// What it tries, the drawing's width and height, what lies on it, and the name of its pixels.
    type Drawn = (&'static str, (u32, u32), &'static [Laid], &'static str);

    #[rustfmt::skip]
    const DRAWINGS: [Drawn; 7] = [
        ("as it is", (9, 7), &[((9, 7, 1), [100_000, 0, 0, 100_000], [0, 0])], "6ccda52b45bebbcc06da2b47998b23873b98fd8ea2644bb47bdc4716be8658359f5704c5a3fc13e07aec5eea65e62992e9d52065e38f8dc2ec50317324821cfe"),
        ("smaller, over another", (20, 16), &[((20, 16, 3), [100_000, 0, 0, 100_000], [0, 0]), ((31, 23, 5), [43_440, 0, 0, 43_440], [325, -210])], "56950fd1e0840ab319cc47c872c936497997b56b244c6e5e82368679929274a542271bb03bcd5ac908019f2ee09502772302f6509949bbae9fbf7e25a162a9e8"),
        ("turned", (24, 24), &[((15, 9, 7), [81_915, 57_358, -57_358, 81_915], [900, 150])], "6b5622ce8ddb1a722a7a174512db16eb7d8c34f9f8e01770d5e7e4d2237cb69c5d1f448a27cce61f5fa60ea086b453d47af60ee156c0d11cf541900227cfdd5e"),
        ("mirrored and off the edge", (16, 12), &[((13, 11, 9), [-120_000, 0, 0, 95_000], [1405, -333])], "e54cd336fb1b887a8e8716ac2c0fbdefd3a3e4206111cd2fd1b918441055b5a20bef9726646f1c70464db87f72d21ddfe63a4e0bb25e58153bb80b2580da6b30"),
        ("sixteen times", (40, 40), &[((3, 3, 11), [1_600_000, 0, 0, 1_600_000], [-400, -650])], "203968aba7fd376fd3b6e581b3df9d4ad841ca5dc03477dd96a4a78c53a1f87d59946b60d15322d8602771a82fe833643d8ee58826cc444c0948ccbd56971e10"),
        ("a sixteenth", (12, 12), &[((120, 90, 13), [6250, 0, 0, 6250], [211, 77])], "96f2586ca3bca17e6ae6767465f988d5990a30c9bcae75d7e9890f3a05c492c572dfe2753db2f935110c6ae0890befa9a7cf2cd9819513cdccd8064cadef5f9e"),
        ("far away", (8, 8), &[((4, 4, 2), [100_000, 0, 0, 100_000], [1_638_400, -1_638_400])], "47c86b3adc888769d2b9ee3e9265919c98c857d629f8fec67492f9b4e2b460293c139cfc7175419c592a3184f491feb9925e329baa49e8f5ea0b1c206c30289a"),
    ];
}
