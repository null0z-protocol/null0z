//! What a drawing is put together from: which picture a layer has for the bytes it is chosen by, where the picture lies on
//! the drawing, and by how much it is moved. A card may hold such lists itself, and a table is a file of them that many
//! cards name, so that a part is described once for all of them.

use crate::card::{named, once};
use hash::Digest;
use rpc::Json;
use std::collections::BTreeMap;

/// Most bytes of a table.
pub const TABLE: usize = 1 << 18;
/// What the numbers that turn and scale a picture count in: this is 1.
pub const TURN: i64 = 100_000;
/// Most times a picture is made larger or smaller.
const SCALE: i64 = 16;
/// Farthest a picture is moved, in hundredths of a pixel.
const FAR: i64 = 16_384 * 100;

/// Where a picture lies on a drawing: its point (u, v) is at (a u + c v + x, b u + d v + y).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    /// `a`, `b`, `c` and `d`, in 100,000ths.
    pub turn: [i64; 4],
    /// `x` and `y`, in hundredths of a pixel.
    pub at: [i64; 2],
}

/// By the name of a layer, and then by the values of the bytes it is chosen by.
type By<T> = BTreeMap<String, BTreeMap<Vec<u8>, T>>;

/// The three lists. Any may be empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Table {
    pub(crate) pictures: By<Digest>,
    pub(crate) places: By<Place>,
    pub(crate) moves: By<[i64; 2]>,
}

impl Table {
    /// The table in `file`, if every wallet reads it alike and it says something.
    #[must_use]
    pub fn read(file: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(file).ok().filter(|text| text.len() <= TABLE)?;
        Self::of(&rpc::parse(text)?).filter(|table| *table != Self::default())
    }

    /// The lists among the fields of `json`.
    pub(crate) fn of(json: &Json) -> Option<Self> {
        let place = |json: &Json| {
            let [turn @ .., across, down]: [i64; 6] = whole(json)?;
            Place { turn, at: [across, down] }.sound()
        };
        let far = |json: &Json| whole(json).filter(|by: &[i64; 2]| by.iter().all(|by| by.abs() <= FAR));
        Some(Self {
            pictures: by(once(json, "pictures")?, named)?,
            places: by(once(json, "places")?, place)?,
            moves: by(once(json, "moves")?, far)?,
        })
    }

    /// The names of all its pictures.
    pub fn pictures(&self) -> impl Iterator<Item = &Digest> {
        self.pictures.values().flat_map(BTreeMap::values)
    }
}

impl Place {
    /// The place moved by so much, if that is one.
    #[must_use]
    pub fn moved(self, by: [i64; 2]) -> Option<Self> {
        Self { at: [self.at[0] + by[0], self.at[1] + by[1]], ..self }.sound()
    }

    /// `a d - b c`: how much larger the picture's area is, in units of [`TURN`] squared.
    pub(crate) fn area(self) -> i64 {
        let [a, b, c, d] = self.turn;
        a * d - b * c
    }

    /// Itself, if no picture is made too large or too small by it or lies too far away.
    fn sound(self) -> Option<Self> {
        let near = self.at.iter().all(|at| at.abs() <= FAR) && self.turn.iter().all(|n| n.abs() <= SCALE * TURN);
        (near && self.area().abs() >= (TURN / SCALE).pow(2)).then_some(self)
    }
}

/// `{"<layer>": {"<bytes in hex>": ...}}`, or nothing at all.
fn by<T>(json: &Json, read: impl Fn(&Json) -> Option<T>) -> Option<By<T>> {
    let fields = |json| match json {
        &Json::Null => Some(&[][..]),
        Json::Object(fields) => Some(&fields[..]),
        _ => None,
    };
    let mut all = By::new();
    for (layer, its) in fields(json)? {
        let mut chosen = BTreeMap::new();
        for (is, what) in fields(its)? {
            chosen.insert(login::bytes(is)?, read(what)?).is_none().then_some(())?;
        }
        all.insert(layer.clone(), chosen).is_none().then_some(())?;
    }
    Some(all)
}

/// A list of so many whole numbers.
pub(crate) fn whole<const N: usize>(json: &Json) -> Option<[i64; N]> {
    let Json::List(list) = json else { return None };
    list.iter().map(number).collect::<Option<Vec<_>>>()?.try_into().ok()
}

/// A whole number written in the one way there is: other programs might read `1.0` or `01` differently.
pub(crate) fn number(json: &Json) -> Option<i64> {
    let Json::Number(text) = json else { return None };
    text.parse().ok().filter(|number: &i64| number.to_string() == *text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn placed(numbers: &str) -> Option<Place> {
        let table = Table::read(format!(r#"{{"places":{{"sail":{{"0c":[{numbers}]}}}}}}"#).as_bytes())?;
        Some(table.places["sail"][&[12][..]])
    }

    #[test]
    fn a_table_says_which_picture_and_where_and_how_far_it_moves() {
        let name = login::hex(&[5; 64]);
        let table = format!(
            r#"{{"pictures":{{"sail":{{"0c01":"{name}"}}}},"places":{{"sail":{{"0c01":[100000,0,0,-50000,-7,1200]}}}},
            "moves":{{"sail":{{"02":[-300,0]}}}},"more":7}}"#
        );
        let table = Table::read(table.as_bytes()).unwrap();
        assert_eq!(table.pictures().collect::<Vec<_>>(), [&[5; 64]]);
        let place = Place { turn: [TURN, 0, 0, -TURN / 2], at: [-7, 1200] };
        assert_eq!(table.places["sail"][&[12, 1][..]], place);
        assert_eq!(place.moved(table.moves["sail"][&[2][..]]), Some(Place { at: [-307, 1200], ..place }));
    }

    #[test]
    fn a_place_keeps_its_bounds_and_every_number_has_one_spelling() {
        assert!(placed("100000,0,0,100000,0,0").is_some());
        for good in ["1600000,0,0,1600000,1638400,-1638400", "6250,0,0,6250,0,0", "0,6250,6250,0,0,0"] {
            assert!(placed(good).is_some(), "{good}");
        }
        for bad in [
            "1600001,0,0,100000,0,0",
            "100000,0,0,100000,1638401,0",
            "100000,0,0,100000,0,-1638401",
            "6249,0,0,6250,0,0",
            "100000,100000,100000,100000,0,0",
            "0,0,0,0,0,0",
            "100000,0,0,100000,0",
            "100000,0,0,100000,0,0,0",
            "100000.0,0,0,100000,0,0",
            "1e5,0,0,100000,0,0",
            "+100000,0,0,100000,0,0",
            "0100000,0,0,100000,0,0",
            "100000,-0,0,100000,0,0",
            "100000,00,0,100000,0,0",
            r#""100000",0,0,100000,0,0"#,
            "99999999999999999999,0,0,100000,0,0",
        ] {
            assert_eq!(placed(bad), None, "{bad}");
        }
        let edge = Place { turn: [TURN, 0, 0, TURN], at: [FAR, 0] };
        assert!(edge.moved([0, 0]).is_some() && edge.moved([1, 0]).is_none(), "after it is moved");
    }

    #[test]
    fn a_table_that_can_be_read_in_two_ways_is_none() {
        let name = login::hex(&[5; 64]);
        for bad in [
            "",
            "{}",
            "[]",
            r#"{"more":7}"#,
            r#"{"places":{}}"#,
            r#"{"places":7}"#,
            r#"{"places":{"sail":7}}"#,
            r#"{"moves":{"sail":{"00":[1,2]}},"moves":{}}"#,
            r#"{"moves":{"sail":{"00":[1,2]},"sail":{}}}"#,
            r#"{"moves":{"sail":{"00":[1,2],"00":[1,2]}}}"#,
            r#"{"moves":{"sail":{"0A":[1,2]}}}"#,
            r#"{"moves":{"sail":{"0":[1,2]}}}"#,
            r#"{"moves":{"sail":{"00":[1]}}}"#,
            r#"{"moves":{"sail":{"00":[1638401,0]}}}"#,
            &format!(r#"{{"pictures":{{"sail":{{"00":"{}"}}}}}}"#, &name[1..]),
            &format!(r#"{{"pictures":{{"sail":{{"00":"{}"}}}}}}"#, name.replace("05", "0G")),
        ] {
            assert_eq!(Table::read(bad.as_bytes()), None, "{bad}");
        }
        let good = r#"{"moves":{"sail":{"0a":[1,2]}}}"#;
        let long = |more: usize| format!("{good}{}", " ".repeat(TABLE - good.len() + more));
        assert!(Table::read(long(0).as_bytes()).is_some() && Table::read(long(1).as_bytes()).is_none());
    }
}
