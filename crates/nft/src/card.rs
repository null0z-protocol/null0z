//! The card of an NFT: a JSON file with the fields NFTs have on other chains, whose `image` is the name of a picture's file.
//! `drawing` is this form's own: pictures chosen by the bytes of the data and laid over one another, each in a place of its
//! own. What it chooses from may stand in tables that many cards name (`Table`), so a part used by a whole collection is one
//! file, and what a collection grows by leaves every file before it as it is.

use crate::draw::DRAWN;
use crate::table::{Place, Table, number, whole};
use hash::Digest;
use rpc::Json;
use std::ops::RangeInclusive;

/// Most bytes of a card.
pub const CARD: usize = 1 << 16;
/// Most layers of a card, each of one picture.
pub const LAYERS: usize = 16;
/// Most tables a card names.
pub const TABLES: usize = 8;
/// Most bytes of the tables of a card, together.
pub const TOLD: usize = 1 << 20;
/// Most bytes of the data a layer is chosen and moved by.
const BYTES: usize = 8;
/// Most bytes of the pictures drawn for one NFT, together.
pub const PICTURES: usize = 1 << 23;
/// Most characters of a name.
const NAME: usize = 64;
/// The marks that stand over or under the letter before them.
const OVER: [RangeInclusive<char>; 5] = [
    '\u{300}'..='\u{36f}',
    '\u{1ab0}'..='\u{1aff}',
    '\u{1dc0}'..='\u{1dff}',
    '\u{20d0}'..='\u{20ff}',
    '\u{fe20}'..='\u{fe2f}',
];

/// What a card says. The words are anyone's: they are shown beside the issuer's address and prove nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// What the thing is called, in one line of 64 characters at most.
    pub name: String,
    /// The collection it is of, or nothing.
    pub collection: String,
    /// More on it, or nothing.
    pub description: String,
    /// What it has, each with what it is: `trait_type` and `value` elsewhere.
    pub attributes: Vec<(String, String)>,
    /// The name of its picture where nothing is drawn.
    pub image: Digest,
    /// How a picture of it is drawn, if it is.
    pub drawing: Option<Drawing>,
}

/// Pictures laid over one another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drawing {
    /// Its width and height in pixels.
    pub size: (u32, u32),
    /// The names of its tables, in the order they are looked into.
    pub tables: Vec<Digest>,
    /// The layers, the lowest first.
    layers: Vec<Layer>,
    /// What the card says itself, looked into before the tables.
    own: Table,
}

/// One of them.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Layer {
    /// What the tables call it.
    of: String,
    /// Where in the data the bytes are that its picture and its place are chosen by.
    bytes: Vec<usize>,
    /// And those it is moved by, if it is.
    moves: Vec<usize>,
}

impl Card {
    /// The card in `file`, if every wallet reads it alike: no field these read is there twice, and each picture is a name.
    #[must_use]
    pub fn read(file: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(file).ok().filter(|text| text.len() <= CARD)?;
        let card = rpc::parse(text)?;
        let words = |field| match once(&card, field)? {
            Json::Null => Some(""),
            words => words.text(),
        };
        let attributes = list(once(&card, "attributes")?)?;
        let twice = |of: &Json| ["trait_type", "value"].map(|field| once(of, field)).contains(&None);
        if attributes.iter().any(|of| matches!(of, Json::Object(_)) && twice(of)) {
            return None;
        }
        Some(Self {
            name: Some(line(words("name")?)).filter(|name| !name.is_empty())?,
            collection: line(words("collection")?),
            description: shown(words("description")?),
            attributes: attributes.iter().filter_map(attribute).collect(),
            image: named(once(&card, "image")?)?,
            drawing: match once(&card, "drawing")? {
                Json::Null => None,
                drawing => Some(Drawing::read(drawing)?),
            },
        })
    }
}

impl Drawing {
    fn read(json: &Json) -> Option<Self> {
        let side = |side| u32::try_from(side).ok().filter(|side| (1..=DRAWN).contains(side));
        let [width, height] = whole(once(json, "size")?)?;
        Some(Self {
            size: (side(width)?, side(height)?),
            tables: list(once(json, "tables")?)
                .filter(|tables| tables.len() <= TABLES)?
                .iter()
                .map(named)
                .collect::<Option<_>>()?,
            layers: list(once(json, "layers")?)
                .filter(|layers| (1..=LAYERS).contains(&layers.len()))?
                .iter()
                .map(Layer::read)
                .collect::<Option<_>>()?,
            own: Table::of(json)?,
        })
    }

    /// The pictures of an NFT that says `data` and where they lie, the lowest first, by the card's `tables` in their order.
    /// With none the card's `image` is shown, and so it is where a table or one of these pictures cannot be had: half a
    /// drawing would be another thing.
    #[must_use]
    pub fn shows(&self, data: &[u8], tables: &[Table]) -> Option<Vec<(Digest, Place)>> {
        let from: Vec<_> = [&self.own].into_iter().chain(tables).collect();
        let layers = self.layers.iter().map(|layer| layer.shows(data, &from)).collect::<Option<Vec<_>>>()?;
        let shown = layers.concat();
        (tables.len() == self.tables.len() && !shown.is_empty()).then_some(shown)
    }

    /// The names of the pictures the card names itself.
    pub fn pictures(&self) -> impl Iterator<Item = &Digest> {
        self.own.pictures()
    }
}

impl Layer {
    /// `{"of": "sail", "bytes": [73, 74], "moves": [75]}`: the picture and the place the tables have under `sail` for the
    /// values of bytes 73 and 74, moved by what they have for that of byte 75.
    fn read(layer: &Json) -> Option<Self> {
        let bytes = |field| {
            let place = |at: i64| usize::try_from(at).ok().filter(|at| *at < tx::DATA);
            list(once(layer, field)?)?.iter().map(|at| place(number(at)?)).collect::<Option<Vec<_>>>()
        };
        let (of, bytes, moves) = (once(layer, "of")?.text()?.into(), bytes("bytes")?, bytes("moves")?);
        (bytes.len() + moves.len() <= BYTES).then_some(Self { of, bytes, moves })
    }

    /// Its picture and place, or none where no table has both; or `None` if it is moved to where no picture may lie.
    fn shows(&self, data: &[u8], tables: &[&Table]) -> Option<Vec<(Digest, Place)>> {
        let is = |bytes: &[usize]| bytes.iter().map(|at| data.get(*at).copied()).collect::<Option<Vec<_>>>();
        let Some(chosen) = is(&self.bytes) else { return Some(vec![]) };
        let picture = tables.iter().find_map(|table| table.pictures.get(&self.of)?.get(&chosen));
        let place = tables.iter().find_map(|table| table.places.get(&self.of)?.get(&chosen));
        let (Some(picture), Some(place)) = (picture, place) else { return Some(vec![]) };
        let by = is(&self.moves).and_then(|by| tables.iter().find_map(|table| table.moves.get(&self.of)?.get(&by)));
        Some(vec![(*picture, place.moved(*by.unwrap_or(&[0, 0]))?)])
    }
}

/// The field `name` of `json`, `Null` if it has none: of two by one name another program might read the other.
pub(crate) fn once<'a>(json: &'a Json, name: &str) -> Option<&'a Json> {
    let Json::Object(fields) = json else { return None };
    (fields.iter().filter(|(field, _)| field == name).count() < 2).then(|| json.get(name))
}

fn list(json: &Json) -> Option<&[Json]> {
    match json {
        Json::List(list) => Some(list),
        Json::Null => Some(&[]),
        _ => None,
    }
}

/// The name of a file, in hex.
pub(crate) fn named(json: &Json) -> Option<Digest> {
    login::bytes(json.text()?)?.try_into().ok()
}

/// One that is of another form elsewhere is passed over: it is for reading alone.
fn attribute(json: &Json) -> Option<(String, String)> {
    let value = match json.get("value") {
        Json::Text(value) => shown(value),
        Json::Number(value) => value.clone(),
        Json::Bool(value) => value.to_string(),
        _ => return None,
    };
    Some((shown(json.get("trait_type").text()?), value))
}

/// `text` as one line of [`NAME`] characters at most, without what is not seen or turns the words around it: how a wallet
/// shows a name that anyone may have chosen.
#[must_use]
pub fn line(text: &str) -> String {
    shown(text).replace('\n', " ").trim().chars().take(NAME).collect()
}

/// `text` without what is not seen or turns the words around it: marks that change the direction, characters of no width,
/// and more than two marks over one letter, which would reach into the lines above.
fn shown(text: &str) -> String {
    let hidden = |c: char| {
        let turns = matches!(c, '\u{61c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}');
        turns
            || matches!(
                c,
                '\u{ad}' | '\u{34f}' | '\u{115f}' | '\u{1160}' | '\u{180e}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}'
            )
            || matches!(c, '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
            || c.is_control() && c != '\n'
    };
    let mut marks = 0;
    let stacked = |c: &char| {
        marks = if OVER.iter().any(|over| over.contains(c)) { marks + 1 } else { 0 };
        marks <= 2
    };
    text.chars().filter(|c| !hidden(*c)).filter(stacked).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(of: u8) -> String {
        login::hex(&[of; 64])
    }

    fn read(card: &str) -> Option<Card> {
        Card::read(card.as_bytes())
    }

    /// A boat with a hull by its byte 73, in the card itself, and a sail by its bytes 74 and 75, in a table, that its hull moves.
    fn drawn(more: &str) -> String {
        format!(
            r#"{{"name":"Boat","image":"{}","drawing":{{"size":[40,30],"tables":["{}"],"layers":[{{"of":"hull","bytes":[73]}},
            {{"of":"sail","bytes":[74,75],"moves":[73]}}],"pictures":{{"hull":{{"00":"{}","01":"{}"}}}},
            "places":{{"hull":{{"00":[100000,0,0,100000,0,0],"01":[100000,0,0,100000,0,0]}}}}{more}}}}}"#,
            name(1),
            name(9),
            name(2),
            name(3)
        )
    }

    fn sails() -> Table {
        let table = format!(
            r#"{{"pictures":{{"sail":{{"0c01":"{}","0c02":"{}"}},"hull":{{"01":"{}","02":"{}"}}}},
            "places":{{"sail":{{"0c01":[50000,0,0,50000,700,-100]}},"hull":{{"02":[100000,0,0,100000,0,0]}}}},
            "moves":{{"sail":{{"01":[-200,0],"02":[1638000,0]}}}}}}"#,
            name(4),
            name(5),
            name(6),
            name(7)
        );
        Table::read(table.as_bytes()).unwrap()
    }

    #[test]
    fn a_card_says_what_nfts_say_elsewhere() {
        let card = format!(
            r#"{{"name":"Boat 412","description":"Two sails.\nNo oars.","image":"{}","external_url":"https://x.example",
            "attributes":[{{"trait_type":"Sail","value":"red"}},{{"trait_type":"Length","value":12.5,"display_type":"number"}},
            {{"trait_type":"Afloat","value":true}},{{"value":"no name"}},{{"trait_type":"None","value":null}},7]}}"#,
            name(1)
        );
        let said = read(&card).unwrap();
        assert_eq!((&*said.name, &*said.collection, &*said.description), ("Boat 412", "", "Two sails.\nNo oars."));
        let has = [("Sail", "red"), ("Length", "12.5"), ("Afloat", "true")];
        assert_eq!(said.attributes, has.map(|(what, is)| (what.to_string(), is.to_string())));
        assert_eq!((said.image, said.drawing), ([1; 64], None));
    }

    #[test]
    fn a_picture_is_drawn_from_the_bytes_of_the_data() {
        let drawing = read(&drawn("")).unwrap().drawing.unwrap();
        assert_eq!((drawing.size, &drawing.tables), ((40, 30), &vec![[9; 64]]));
        assert_eq!(drawing.pictures().collect::<Vec<_>>(), [&[2; 64], &[3; 64]]);
        let data = |hull, sail, stage| [&[0; 73][..], &[hull, sail, stage]].concat();
        let shows = |data: &[u8]| drawing.shows(data, &[sails()]);
        let (hull, sail) = ([100_000, 0, 0, 100_000], [50_000, 0, 0, 50_000]);
        let at = |turn, x, y| Place { turn, at: [x, y] };
        assert_eq!(shows(&data(0, 12, 1)).unwrap(), [([2; 64], at(hull, 0, 0)), ([4; 64], at(sail, 700, -100))]);
        let moved = [([3; 64], at(hull, 0, 0)), ([4; 64], at(sail, 500, -100))];
        assert_eq!(shows(&data(1, 12, 1)).unwrap(), moved, "the card's own hull, and the sail where that moves it");
        assert_eq!(shows(&data(0, 12, 2)).unwrap().len(), 1, "a sail without a place");
        assert_eq!(shows(&data(2, 0, 0)).unwrap(), [([7; 64], at(hull, 0, 0))], "a hull of the table's");
        assert_eq!(shows(&data(2, 12, 1)), None, "moved to where none may lie");
        assert_eq!(shows(&data(3, 0, 0)), None, "nothing to draw");
        assert_eq!(shows(&data(1, 12, 1)[..75]).unwrap().len(), 1, "data that ends before");
        assert_eq!(drawing.shows(&data(0, 12, 1), &[]), None, "a table is missing");
        // Of two tables the first that has it counts.
        let two = drawn("").replace(&format!(r#"["{}"]"#, name(9)), &format!(r#"["{}","{}"]"#, name(8), name(9)));
        let other = format!(r#"{{"pictures":{{"sail":{{"0c01":"{}"}}}}}}"#, name(8));
        let tables = [Table::read(other.as_bytes()).unwrap(), sails()];
        let of_two = read(&two).unwrap().drawing.unwrap().shows(&data(0, 12, 1), &tables).unwrap();
        assert_eq!(of_two[1], ([8; 64], at(sail, 700, -100)));
    }

    #[test]
    fn a_card_that_can_be_read_in_two_ways_or_names_no_picture_is_none() {
        let good = format!(r#"{{"name":"Boat","image":"{}"}}"#, name(1));
        assert!(read(&good).is_some());
        let image = format!(r#""image":"{}""#, name(1));
        for bad in [
            "",
            "[]",
            "{}",
            &format!("{{{image}}}"),
            &format!(r#"{{"name":" ",{image}}}"#),
            &format!(r#"{{"name":7,{image}}}"#),
            r#"{"name":"Boat"}"#,
            r#"{"name":"Boat","image":"https://files.example/boat.png"}"#,
            &format!(r#"{{"name":"Boat","image":"{}"}}"#, &name(1)[2..]),
            &format!(r#"{{"name":"Boat",{image},"image":"{}"}}"#, name(2)),
            &format!(r#"{{"name":"Boat","name":"Ship",{image}}}"#),
            &format!(r#"{{"name":"Boat",{image},"attributes":"red"}}"#),
            &format!(
                r#"{{"name":"Boat",{image},"attributes":[{{"trait_type":"Sail","value":"red","value":"blue"}}]}}"#
            ),
            &format!(
                r#"{{"name":"Boat",{image},"attributes":[{{"trait_type":"Sail","trait_type":"Hull","value":7}}]}}"#
            ),
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
        let long = |more: usize| format!("{good}{}", " ".repeat(CARD - good.len() + more));
        assert!(read(&long(0)).is_some() && read(&long(1)).is_none());
        assert_eq!(Card::read(&[good.as_bytes(), &[0xff]].concat()), None, "no text");
    }

    #[test]
    fn a_drawing_keeps_its_bounds() {
        let good = drawn("");
        assert!(read(&good).is_some());
        let sail = r#"{"of":"sail","bytes":[74,75],"moves":[73]}"#;
        let layers = |number: usize| good.replacen(sail, &vec![sail; number].join(","), 1);
        let tables = |number: usize| {
            good.replacen(&format!(r#""{}""#, name(9)), &vec![format!(r#""{}""#, name(9)); number].join(","), 1)
        };
        assert!(read(&layers(LAYERS - 1)).is_some() && read(&layers(LAYERS)).is_none());
        assert!(read(&tables(TABLES)).is_some() && read(&tables(TABLES + 1)).is_none());
        let bytes = |bytes: &str| good.replacen("[74,75]", bytes, 1);
        assert!(read(&bytes("[74,75,76,77,78,79,80]")).is_some() && read(&bytes("[1023]")).is_some());
        for bad in [
            bytes("[74,75,76,77,78,79,80,81]"),
            bytes("[1024]"),
            bytes("[-1]"),
            bytes("[074]"),
            bytes("74"),
            good.replacen("[40,30]", "[1025,30]", 1),
            good.replacen("[40,30]", "[40,0]", 1),
            good.replacen("[40,30]", "[40]", 1),
            good.replacen(r#""size":[40,30],"#, "", 1),
            good.replacen(r#""of":"sail","#, "", 1),
            good.replacen(&name(9), "red", 1),
            drawn(r#","places":{}"#),
            drawn(r#","tables":[]"#),
            drawn(r#","moves":{"sail":[1,2]}"#),
            format!(r#"{{"name":"Boat","image":"{}","drawing":7}}"#, name(1)),
            format!(r#"{{"name":"Boat","image":"{}","drawing":{{"size":[1,1],"layers":[]}}}}"#, name(1)),
        ] {
            assert_eq!(read(&bad), None, "{bad}");
        }
    }

    #[test]
    fn a_card_as_long_as_one_may_be_is_read_whatever_fills_it() {
        let deep = |levels| "[".repeat(levels) + &"]".repeat(levels);
        let sail = r#"{"trait_type":"","value":0}"#;
        // Each of them over and over, in a field that is passed over and among what the NFT has.
        for fill in ["0", r#""""#, "[]", "[0]", r#"{"":0}"#, r#""\u0301""#, &deep(7), sail] {
            for field in ["more", "attributes"] {
                let start = format!(r#"{{"name":"Boat","image":"{}","{field}":[{fill}"#, name(1));
                let more = format!(",{fill}").repeat((CARD - start.len() - 2) / (fill.len() + 1));
                let card = start + &more + "]}";
                let card = " ".repeat(CARD - card.len()) + &card;
                let has = read(&card).unwrap_or_else(|| panic!("{field}: {fill}")).attributes.len();
                assert_eq!(has > 1_000, (field, fill) == ("attributes", sail), "{field}: {fill}");
            }
        }
        let nested = |levels| read(&format!(r#"{{"name":"Boat","image":"{}","more":{}}}"#, name(1), deep(levels)));
        assert!(nested(8).is_some() && nested(9).is_none());
    }

    #[test]
    fn words_hide_nothing() {
        let called = |name: &str| {
            let card = format!(r#"{{"name":"{name}","description":"a\nb","image":"{}"}}"#, self::name(1));
            read(&card).map(|card| (card.name, card.description))
        };
        let named = |name: &str| called(name).unwrap().0;
        assert_eq!(called("Boat").unwrap(), ("Boat".into(), "a\nb".into()));
        assert_eq!(named(r"Bo\u202eat\u200b \u0007⛵"), "Boat ⛵");
        assert_eq!(named(r"\u3164B\u00ado\u034fa\u115f\u1160\u180et\u2800\uffa0"), "Boat");
        assert_eq!(called(r"\u3164\u2800"), None, "a name no one sees");
        assert_eq!(
            named(r"e\u0301\u0323\u0301\u0489x\u0301"),
            "e\u{301}\u{323}\u{489}x\u{301}",
            "two marks over a letter"
        );
        assert_eq!(named(r"Boat\nNot by us"), "Boat Not by us", "one line");
        assert_eq!((named(&"é".repeat(64)), named(&"é".repeat(65))), ("é".repeat(64), "é".repeat(64)));
    }
}
