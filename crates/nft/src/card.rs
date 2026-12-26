//! The card of an NFT: a JSON file with the fields NFTs have on other chains, whose `image` is the name of a picture's file.
//! `layers` is this form's own: pictures chosen by the bytes of the data, drawn over one another. So one card shows every
//! thing of a collection, and one that a contract changes shows what it is now with nobody at hand to write another.

use hash::Digest;
use rpc::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

/// Most bytes of a card.
pub const CARD: usize = 1 << 19;
/// Most layers of a card.
pub const LAYERS: usize = 16;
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
    /// The name of its picture where no layer has one.
    pub image: Digest,
    layers: Vec<Layer>,
}

/// One of the pictures drawn over one another.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Layer {
    /// Places in the data.
    bytes: Vec<usize>,
    /// The name of the picture for what the bytes there are.
    images: BTreeMap<Vec<u8>, Digest>,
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
            layers: list(once(&card, "layers")?)
                .filter(|layers| layers.len() <= LAYERS)?
                .iter()
                .map(Layer::read)
                .collect::<Option<_>>()?,
        })
    }

    /// The names of the pictures of an NFT that says `data`, to be drawn over one another, the lowest first.
    #[must_use]
    pub fn shows(&self, data: &[u8]) -> Vec<Digest> {
        let layers: Vec<_> = self.layers.iter().filter_map(|layer| layer.shows(data)).collect();
        if layers.is_empty() { vec![self.image] } else { layers }
    }

    /// The name of every picture it may show.
    #[must_use]
    pub fn pictures(&self) -> BTreeSet<Digest> {
        self.layers.iter().flat_map(|layer| layer.images.values()).chain([&self.image]).copied().collect()
    }

    /// The most bytes the pictures drawn for one NFT take together, whatever its data, by the `long` of each: more than
    /// [`PICTURES`] no wallet fetches.
    #[must_use]
    pub fn draws(&self, long: impl Fn(&Digest) -> usize) -> usize {
        self.layers
            .iter()
            .filter_map(|layer| layer.images.values().map(&long).max())
            .sum::<usize>()
            .max(long(&self.image))
    }
}

impl Layer {
    /// `{"bytes": [73, 74], "images": {"0c01": "<name>", ...}}`: the picture where byte 73 is 12 and byte 74 is 1.
    fn read(layer: &Json) -> Option<Self> {
        let place = |at: &Json| usize::try_from(at.number()?).ok().filter(|at| *at < tx::DATA);
        let bytes = list(once(layer, "bytes")?)?.iter().map(place).collect::<Option<Vec<_>>>()?;
        let Json::Object(fields) = once(layer, "images")? else { return None };
        let mut images = BTreeMap::new();
        for (is, name) in fields {
            let is = login::bytes(is).filter(|is| is.len() == bytes.len())?;
            images.insert(is, named(name)?).is_none().then_some(())?;
        }
        Some(Self { bytes, images })
    }

    fn shows(&self, data: &[u8]) -> Option<Digest> {
        let is = self.bytes.iter().map(|at| data.get(*at).copied()).collect::<Option<Vec<_>>>()?;
        self.images.get(&is).copied()
    }
}

/// The field `name` of `json`, `Null` if it has none: of two by one name another program might read the other.
fn once<'a>(json: &'a Json, name: &str) -> Option<&'a Json> {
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
fn named(json: &Json) -> Option<Digest> {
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

    /// A boat with a hull by its byte 73 and a sail by its bytes 74 and 75.
    fn layered(sails: &str) -> String {
        format!(
            r#"{{"name":"Boat","image":"{}","layers":[{{"bytes":[73],"images":{{"00":"{}","01":"{}"}}}},
            {{"bytes":[74,75],"images":{{{sails}}}}}]}}"#,
            name(1),
            name(2),
            name(3)
        )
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
        assert_eq!((said.shows(&[]), said.pictures()), (vec![[1; 64]], [[1; 64]].into()));
    }

    #[test]
    fn a_picture_is_drawn_from_the_bytes_of_the_data() {
        let card = read(&layered(&format!(r#""0c01":"{}""#, name(4)))).unwrap();
        let data = |hull, sail, stage| [&[0; 73][..], &[hull, sail, stage]].concat();
        assert_eq!(card.shows(&data(1, 12, 1)), [[3; 64], [4; 64]], "the sail over the hull");
        assert_eq!(card.shows(&data(0, 12, 2)), [[2; 64]], "no such sail");
        assert_eq!(card.shows(&data(2, 0, 0)), [[1; 64]], "nor such a hull");
        assert_eq!(card.shows(&data(1, 12, 1)[..75]), [[3; 64]], "data that ends before");
        assert_eq!(card.pictures(), (1..5).map(|of| [of; 64]).collect());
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
            &format!(r#"{{"name":"Boat",{image},"layers":[7]}}"#),
            &format!(r#"{{"name":"Boat",{image},"layers":[{{"bytes":[1024],"images":{{}}}}]}}"#),
            &format!(r#"{{"name":"Boat",{image},"layers":[{{"bytes":[73]}}]}}"#),
            &layered(&format!(r#""0c":"{}""#, name(4))),
            &layered(r#""0c01":"red""#),
            &layered(&format!(r#""0c01":"{}","0c01":"{}""#, name(4), name(5))),
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
        let long = |more: usize| format!("{good}{}", " ".repeat(CARD - good.len() + more));
        assert!(read(&long(0)).is_some() && read(&long(1)).is_none());
        assert_eq!(Card::read(&[good.as_bytes(), &[0xff]].concat()), None, "no text");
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
                assert_eq!(has > 10_000, (field, fill) == ("attributes", sail), "{field}: {fill}");
            }
        }
        // As many pictures as it holds, each chosen by two bytes.
        let sails: Vec<_> = (0..3_790).map(|is| format!(r#""{is:04x}":"{}""#, name(4))).collect();
        let card = layered(&sails.join(","));
        assert!(card.len() > CARD - 5_000 && read(&card).is_some(), "{}", card.len());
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

    #[test]
    fn a_card_draws_no_more_than_a_wallet_fetches() {
        let layers = |number: usize| {
            let layer = format!(r#"{{"bytes":[73],"images":{{"00":"{}","01":"{}"}}}}"#, name(2), name(3));
            read(&format!(r#"{{"name":"Boat","image":"{}","layers":[{}]}}"#, name(1), vec![layer; number].join(",")))
        };
        assert!(layers(LAYERS).is_some() && layers(LAYERS + 1).is_none());
        let long = |of: &Digest| usize::from(of[0]) * 10;
        assert_eq!((0..3).map(|number| layers(number).unwrap().draws(long)).collect::<Vec<_>>(), [10, 30, 60]);
        assert_eq!(layers(1).unwrap().draws(|of| if of[0] == 1 { 90 } else { 1 }), 90, "the image alone");
        let sails = [(0, 9), (1, 4), (2, 7)].map(|(is, of)| format!(r#""0c0{is}":"{}""#, name(of))).join(",");
        assert_eq!(
            read(&layered(&sails)).unwrap().draws(long),
            30 + 90,
            "of each layer the largest, however many it has"
        );
    }
}
