//! A picture's file as far as anyone looks into it before it is opened: its kind, its width and height, and what lies in it
//! beside the picture. The pixels are for a reader apart.

/// Most pixels a picture is wide or high: a small file may open to a huge one.
pub const SIDE: u32 = 2048;

/// What a picture's file says before it is opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Picture {
    /// Its kind: PNG, JPEG or WebP. Nothing that can run is a picture.
    pub kind: &'static str,
    /// Its width in pixels.
    pub width: u32,
    /// Its height in pixels.
    pub height: u32,
    /// What lies in it that no one sees, by the names its kind has for it: a camera's notes say where and when it was taken.
    pub notes: Vec<String>,
}

/// The width and height, once met, and the notes.
#[derive(Default)]
struct Seen {
    size: Option<(u32, u32)>,
    notes: Vec<String>,
}

/// The picture in `file`, if a wallet shows it: whole, of one width and height, and neither above [`SIDE`].
#[must_use]
pub fn picture(file: &[u8]) -> Option<Picture> {
    let (kind, seen) = match file {
        [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', rest @ ..] => ("image/png", png(rest)?),
        [0xff, 0xd8, rest @ ..] => ("image/jpeg", jpeg(rest)?),
        [b'R', b'I', b'F', b'F', a, b, c, d, rest @ ..] => {
            ("image/webp", webp(rest, u32::from_le_bytes([*a, *b, *c, *d]))?)
        }
        _ => return None,
    };
    let (width, height) =
        seen.size.filter(|(width, height)| (1..=SIDE).contains(width) && (1..=SIDE).contains(height))?;
    Some(Picture { kind, width, height, notes: seen.notes })
}

impl Seen {
    /// Takes the size a part gives, or `None` where another part gave another.
    fn sized(&mut self, size: (u32, u32)) -> Option<()> {
        (*self.size.get_or_insert(size) == size).then_some(())
    }

    fn noted(&mut self, name: &[u8]) {
        self.notes.push(name.escape_ascii().to_string().trim().into());
    }

    /// The end of the picture, with `rest` after it.
    fn ended(mut self, rest: &[u8]) -> Self {
        if !rest.is_empty() {
            self.notes.push(format!("{} bytes after its end", rest.len()));
        }
        self
    }
}

/// Chunks of a length, a name, the bytes and a check of them, up to `IEND` (PNG, 5).
fn png(mut b: &[u8]) -> Option<Seen> {
    let mut seen = Seen::default();
    loop {
        let long = usize::try_from(u32::from_be_bytes(*take(&mut b)?)).ok()?;
        let name = take::<4>(&mut b)?;
        let mut data = cut(&mut b, long)?;
        take::<4>(&mut b)?;
        match name {
            b"IHDR" => seen.sized((u32::from_be_bytes(*take(&mut data)?), u32::from_be_bytes(*take(&mut data)?)))?,
            b"IEND" => return Some(seen.ended(b)),
            b"PLTE" | b"IDAT" | b"tRNS" | b"cHRM" | b"gAMA" | b"iCCP" | b"sBIT" | b"sRGB" | b"cICP" | b"bKGD"
            | b"hIST" | b"pHYs" | b"sPLT" | b"acTL" | b"fcTL" | b"fdAT" => {}
            other => seen.noted(other),
        }
    }
}

/// Segments of a marker, a length that counts itself, and the bytes, up to the marker `d9` (JPEG, B.1).
fn jpeg(mut b: &[u8]) -> Option<Seen> {
    let mut seen = Seen::default();
    loop {
        let filled = b.iter().take_while(|byte| **byte == 0xff).count();
        (filled > 0).then_some(())?;
        b = &b[filled..];
        let [marker] = *take(&mut b)?;
        if marker == 0xd9 {
            return Some(seen.ended(b));
        }
        let long = usize::from(u16::from_be_bytes(*take(&mut b)?));
        let mut data = cut(&mut b, long.checked_sub(2)?)?;
        match marker {
            0xc4 | 0xcc | 0xdb | 0xdd => {}
            0xc0..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => {
                let [_, height @ ..] = *take::<3>(&mut data)?;
                let width = u16::from_be_bytes(*take(&mut data)?);
                seen.sized((width.into(), u16::from_be_bytes(height).into()))?;
            }
            // The picture's own bytes follow, in which `ff` is no marker before 0 or a restart's number.
            0xda => {
                let next = |pair: &[u8]| pair[0] == 0xff && !matches!(pair[1], 0 | 0xd0..=0xd7 | 0xff);
                b = &b[b.windows(2).position(next)?..];
            }
            0xe0 if data.starts_with(b"JFIF\0") => {}
            0xe2 if data.starts_with(b"ICC_PROFILE\0") => {}
            0xee if data.starts_with(b"Adobe") => {}
            0xe0..=0xef => {
                let name = data.split(|byte| *byte == 0).next().unwrap_or_default();
                seen.noted(&name[..name.len().min(32)]);
            }
            0xfe => seen.noted(b"a comment"),
            _ => return None,
        }
    }
}

/// `long` bytes: `WEBP`, then chunks of a name, a length and the bytes, filled up to an even number (RFC 9649).
fn webp(mut b: &[u8], long: u32) -> Option<Seen> {
    let mut seen = Seen::default();
    let mut all = cut(&mut b, usize::try_from(long).ok()?)?;
    (take(&mut all)? == b"WEBP").then_some(())?;
    while !all.is_empty() {
        let name = take::<4>(&mut all)?;
        let long = usize::try_from(u32::from_le_bytes(*take(&mut all)?)).ok()?;
        let mut data = cut(&mut all, long)?;
        cut(&mut all, long % 2)?;
        match name {
            b"VP8X" => {
                take::<4>(&mut data)?;
                let mut side =
                    || take::<3>(&mut data).map(|side| u32::from_le_bytes([side[0], side[1], side[2], 0]) + 1);
                seen.sized((side()?, side()?))?;
            }
            b"VP8L" => {
                (*take(&mut data)? == [0x2f]).then_some(())?;
                let bits = u32::from_le_bytes(*take(&mut data)?);
                seen.sized(((bits & 0x3fff) + 1, (bits >> 14 & 0x3fff) + 1))?;
            }
            b"VP8 " => {
                let [_, _, _, 0x9d, 0x01, 0x2a, a, b, c, d] = *take(&mut data)? else { return None };
                let side = |bytes| u32::from(u16::from_le_bytes(bytes) & 0x3fff);
                seen.sized((side([a, b]), side([c, d])))?;
            }
            b"ANIM" | b"ANMF" | b"ALPH" | b"ICCP" => {}
            other => seen.noted(other),
        }
    }
    Some(seen.ended(b))
}

fn take<'a, const N: usize>(b: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (first, rest) = b.split_first_chunk()?;
    *b = rest;
    Some(first)
}

fn cut<'a>(b: &mut &'a [u8], long: usize) -> Option<&'a [u8]> {
    let (first, rest) = b.split_at_checked(long)?;
    *b = rest;
    Some(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PNG of `size` with `parts` before its end.
    fn png(size: (u32, u32), parts: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let head = [&size.0.to_be_bytes()[..], &size.1.to_be_bytes(), &[8, 6, 0, 0, 0]].concat();
        let chunk = |(name, data): (&[u8; 4], &[u8])| {
            [&u32::try_from(data.len()).unwrap().to_be_bytes()[..], name, data, &[0; 4]].concat()
        };
        let parts = parts.iter().flat_map(|part| chunk(*part));
        let parts: Vec<u8> = chunk((b"IHDR", &head)).into_iter().chain(parts).chain(chunk((b"IEND", &[]))).collect();
        [&b"\x89PNG\r\n\x1a\n"[..], &parts].concat()
    }

    /// A JPEG of `size` with `parts`, a marker's number and its bytes, before its picture.
    fn jpeg(size: (u16, u16), parts: &[(u8, &[u8])]) -> Vec<u8> {
        let segment = |(marker, data): (u8, &[u8])| {
            [&[0xff, marker][..], &u16::try_from(data.len() + 2).unwrap().to_be_bytes(), data].concat()
        };
        let head = [&[8][..], &size.1.to_be_bytes(), &size.0.to_be_bytes(), &[1, 1, 0x11, 0]].concat();
        let parts: Vec<u8> = parts.iter().flat_map(|part| segment(*part)).collect();
        let scan = [&segment((0xda, &[1, 1, 0, 0, 63, 0])), &[5, 0xff, 0, 6, 0xff, 0xd0, 7][..]].concat();
        [&[0xff, 0xd8][..], &parts, &segment((0xc0, &head)), &scan, &[0xff, 0xff, 0xd9]].concat()
    }

    fn webp(parts: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let chunk = |(name, data): &(&[u8; 4], &[u8])| {
            let long = u32::try_from(data.len()).unwrap().to_le_bytes();
            [&name[..], &long, data, &[0][..data.len() % 2]].concat()
        };
        let all = [&b"WEBP"[..], &parts.iter().flat_map(chunk).collect::<Vec<_>>()].concat();
        [&b"RIFF"[..], &u32::try_from(all.len()).unwrap().to_le_bytes(), &all].concat()
    }

    fn size(file: &[u8]) -> Option<(u32, u32)> {
        picture(file).map(|picture| (picture.width, picture.height))
    }

    fn notes(file: &[u8]) -> Vec<String> {
        picture(file).unwrap().notes
    }

    #[test]
    fn a_picture_gives_its_size_before_it_is_opened() {
        let lossy = [0, 0, 0, 0x9d, 1, 0x2a, 44, 1, 200, 0, 9];
        // 300 less one in the first 14 bits, 200 less one in the next.
        let bits = [&[0x2f][..], &(299 + (199u32 << 14)).to_le_bytes(), &[9]].concat();
        let wide = [16, 0, 0, 0, 43, 1, 0, 199, 0, 0];
        for (file, kind) in [
            (png((300, 200), &[(b"IDAT", &[1; 20])]), "image/png"),
            (jpeg((300, 200), &[(0xdb, &[0; 65])]), "image/jpeg"),
            (webp(&[(b"VP8 ", &lossy)]), "image/webp"),
            (webp(&[(b"VP8L", &bits)]), "image/webp"),
            (webp(&[(b"VP8X", &wide), (b"ALPH", &[1]), (b"VP8 ", &lossy)]), "image/webp"),
        ] {
            let of = picture(&file).unwrap();
            assert_eq!((of.kind, of.width, of.height, of.notes.len()), (kind, 300, 200, 0));
            for long in 0..file.len() {
                assert_eq!(picture(&file[..long]), None, "{kind}, {long} bytes of it");
            }
        }
        let other = webp(&[(b"VP8X", &[16, 0, 0, 0, 44, 1, 0, 199, 0, 0]), (b"VP8 ", &lossy)]);
        assert_eq!(size(&other), None, "two sizes");
        for (at, none) in [(3, 0x9e), (4, 2), (5, 0x2b)] {
            let mut wrong = lossy;
            wrong[at] = none;
            assert_eq!(size(&webp(&[(b"VP8 ", &wrong)])), None);
        }
        for (at, none) in [(8, b'V'), (20, 0x2e)] {
            let mut wrong = webp(&[(b"VP8L", &bits)]);
            wrong[at] = none;
            assert_eq!(picture(&wrong), None, "another form's file, or bits of another version");
        }
        assert_eq!(size(&png((300, 200), &[(b"IHDR", &[0, 0, 1, 45, 0, 0, 0, 200])])), None, "two sizes");
        let frame = [8, 0, 200, 1, 45, 1, 1, 0x11, 0];
        assert_eq!(size(&jpeg((300, 200), &[(0xc0, &frame)])), None, "a small one before the one that is drawn");
        for none in [
            &b"<svg xmlns='http://www.w3.org/2000/svg'/>"[..],
            b"GIF89a",
            b"RIFF\x04\0\0\0WAVE",
            b"\xff\xd8\xff\xd9",
            b"",
        ] {
            assert_eq!(picture(none), None);
        }
    }

    #[test]
    fn a_picture_too_large_to_open_is_none() {
        assert_eq!(size(&png((SIDE, SIDE), &[])), Some((SIDE, SIDE)));
        for (width, height) in [(SIDE + 1, 1), (1, SIDE + 1), (0, 1), (1, 0), (u32::MAX, u32::MAX)] {
            assert_eq!(size(&png((width, height), &[])), None, "{width} by {height}");
        }
        assert_eq!(size(&jpeg((2_049, 1), &[])), None);
        assert_eq!(size(&jpeg((1, 0), &[])), None, "a height that comes later");
    }

    #[test]
    fn what_no_one_sees_in_a_picture_is_named() {
        for name in [b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME", b"abCd"] {
            assert_eq!(notes(&png((1, 1), &[(b"IDAT", &[]), (name, b"x")])), [std::str::from_utf8(name).unwrap()]);
        }
        assert_eq!(notes(&png((1, 1), &[(b"iCCP", b"x"), (b"pHYs", &[0; 9])])).len(), 0, "how it is shown");
        let marked: [(u8, &[u8]); 9] = [
            (0xe0, b"JFIF\0\x01"),
            (0xee, b"Adobe\0"),
            (0xe0, b"JFXX\0\x10"),
            (0xe2, b"MPF\0"),
            (0xe1, b"Exif\0\0II"),
            (0xe1, b"http://ns.adobe.com/xap/1.0/\0<x>"),
            (0xe2, b"ICC_PROFILE\0\x01"),
            (0xed, b"Photoshop 3.0\0"),
            (0xfe, b"taken at home"),
        ];
        let named = ["JFXX", "MPF", "Exif", "http://ns.adobe.com/xap/1.0/", "Photoshop 3.0", "a comment"];
        assert_eq!(notes(&jpeg((1, 1), &marked)), named);
        let bits = [0x2f, 0, 0, 0, 0];
        assert_eq!(notes(&webp(&[(b"VP8L", &bits), (b"EXIF", b"x"), (b"XMP ", b"x")])), ["EXIF", "XMP"]);
        for file in [png((1, 1), &[]), jpeg((1, 1), &[]), webp(&[(b"VP8L", &bits)])] {
            assert_eq!(notes(&[&file[..], b"abc"].concat()), ["3 bytes after its end"]);
        }
    }
}
