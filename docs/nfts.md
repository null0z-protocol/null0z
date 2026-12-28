# NFTs

An NFT is an object: an issuer's address, marks and at most 1,024 bytes of data, carried by a coin at a public
address. The chain reads nothing in the data. This page is the form in which wallets read it, so that an NFT made with
any program shows alike in every wallet. The code is the crate `nft`; the commands are `wallet nft-file` and
`wallet nft-make`.

An NFT names its **card**, a file that says what it is, and the card names its **pictures**. A file's name is its hash, so
a wallet takes a file from anyone and sees by itself whether it is the right one.

## The data

| Bytes | What |
|---|---|
| 0 | 128 and the kind, the issuer's own number from 0 to 63. A byte below 128 is data of no form; 192 and above are kept for a later one |
| 1 to 8 | The number, the lowest byte first: which of the issuer's NFTs of that kind it is |
| 9 to 72 | The name of the card |
| 73 | The length of the address, 0 for none |
| from 74 | The address, where the files are: `https://`, a site's name in lower case and a path of at most 64 letters, digits and `/-_.` that ends with `/`. A file is at the address followed by its name in hex |
| the rest | The issuer's own bytes. Wallets leave them alone, and a card's layers may read them |

An object holds a deposit of 0.0001 coin for each 256 bytes of data begun, so an NFT with an address of up to 182
bytes and none of the issuer's own holds 0.0001.

Many NFTs may name one card, and many cards one picture.

## A file's name

A file has 1 byte to 1,048,576. Its name has 64 bytes, written as 128 lower-case hex digits. `H` is TupleHash256
(NIST SP 800-185) with an output of 64 bytes and the customization string `file`.

1. Cut the file into pieces of 1,024 bytes, the last one shorter. Each piece gives `H(piece)`.
2. Join the row of hashes two by two, `H(left, right)`; one left over goes up as it is. Do it again until one is left.
3. The name is `H(length, that one)`, the length as 8 bytes, the lowest first.

Who has the name alone can check any one piece with the hashes beside its way up.

In Python, with `pycryptodome`:

```python
from Crypto.Hash import TupleHash256

def H(*parts):
    hash = TupleHash256.new(digest_bytes=64, custom=b"file")
    for part in parts:
        hash.update(part)
    return hash.digest()

def name(file):
    row = [H(file[at:at + 1024]) for at in range(0, len(file), 1024)]
    while len(row) > 1:
        pairs = [row[at:at + 2] for at in range(0, len(row), 2)]
        row = [H(*pair) if len(pair) == 2 else pair[0] for pair in pairs]
    return H(len(file).to_bytes(8, "little"), row[0]).hex()
```

| File | Name |
|---|---|
| one byte, 0 | `19d1a90d07544dd627ecbc024e271ad45f37e35d0e661b9f8a2049b4f9910982ee3416070e825ab9d75e965c337f8ecd2ca072ed4af0915c196a4c2587506ffd` |
| 1,024 bytes, byte `i` being `i` modulo 251, as in those below | `9dd33eccc689181e734c92c53c91984cd84164452ab2ed55941b2624b9c1298b45e67dc54101aee894f8fbe4686fc3da5fe3fe31c34feeee7e33e5c3f6cf5200` |
| 1,025 bytes | `ad302efc1a96c3878952b17758456b73069db294904f3c9d665df9c93967626c51dd43c418e09f30ba8d57e698f611b8598b924e2155fbd7b11e9b7705732a08` |
| 3,000 bytes | `a2aa82e66d1f16fa9566d9e4dfb9c4160f97543182b7fa27950f36bcb6a51253b748c260eece4b3431612067ef3446e9fa43923f6cb4bbb3b7d63ed258bffd81` |
| 3,072 bytes | `4ec22089d77cbd5e4678cac2108d87231c020760ef7613d9c3d16ace84767b3c4e919297f9cfc3e875db62e79eee4756abefac4632c8e460b4fdc21b623e0bc5` |
| 1,048,576 bytes | `ff4b06a083ae1723b74f31b33b5cf0647071c07e67fcf60d9e798c6522af0f6f714b1bb3a9faa0e89ba510327b5f8cd8d19dab3dde1df11a66204faf25bea232` |

## The card

A JSON file of at most 65,536 bytes, with the fields NFTs have on other chains:

| Field | What |
|---|---|
| `name` | What the NFT is called |
| `image` | The name of its picture's file, in hex |
| `description`, `collection` | Text. May be left out |
| `attributes` | A list of `{"trait_type": "Sail", "value": "red"}`; a value is text, a number, `true` or `false`. May be left out |
| `drawing` | Pictures laid over one another, chosen by the NFT's data. May be left out |

Fields not named here are passed over. A card in which one of them is there twice is none, since two programs might read
it differently. Lists and objects lie in one another at most eight deep below the card itself.

A wallet shows a name or a collection in one line of 64 characters at most, and takes out of any text the characters that
are not seen or turn the words around them.

A picture is a PNG, a JPEG or a WebP, told by its first bytes, at most 2,048 pixels wide and 2,048 high. An SVG or a page is
not shown, because it can run code. Of a picture that moves, the first frame is shown.

## The drawing

With a `drawing`, one card serves many NFTs, and an NFT whose data a contract changes shows what it is now. What many cards
use stands in **tables**, files of their own, so each part of a collection is described once and a collection grows without
changing a file that is there.

```json
{
  "name": "Boat",
  "image": "<name of a picture of any boat>",
  "drawing": {
    "size": [440, 380],
    "tables": ["<name of a table>"],
    "layers": [
      { "of": "hull", "bytes": [74] },
      { "of": "sail", "bytes": [75, 76], "moves": [74] }
    ],
    "pictures": { "hull": { "00": "<name of a red hull>", "01": "<name of a blue hull>" } },
    "places": { "hull": { "00": [100000, 0, 0, 100000, 0, 9000], "01": [100000, 0, 0, 100000, 0, 9000] } }
  }
}
```

| Field | What |
|---|---|
| `size` | The drawing's width and height in pixels, 1 to 1,024 each |
| `tables` | The names of at most 8 tables, which have at most 1,048,576 bytes together, and one named twice counts twice. May be left out |
| `layers` | 1 to 16 layers, the lowest first |
| `pictures`, `places`, `moves` | As in a table, for what this card alone needs. May be left out |

**A table** is a JSON file of at most 262,144 bytes with one or more of three fields. Each has, by the name of a layer and then
by the values of the bytes, in hex with two lower-case digits a byte:

| Field | What |
|---|---|
| `pictures` | The name of a picture |
| `places` | Where it lies: `[a, b, c, d, x, y]` |
| `moves` | By how much it is moved from there: `[x, y]` |

```json
{
  "pictures": { "sail": { "0c01": "<name of a striped sail>" } },
  "places": { "sail": { "0c01": [50000, 0, 0, 50000, 12000, 2500] } },
  "moves": { "sail": { "01": [-300, 0] } }
}
```

**A layer** has a name, `of`, the places in the NFT's data of the `bytes` it is chosen by, and of those it is moved by, `moves`,
which may be left out: at most 8 together. Its picture and its place are what the card has under its name for the values of
those bytes, or else the first table that has it, each looked up by itself. A layer without a picture or without a place is
left out. A move that is not there is none.

`image` is shown where no layer is left, and where a table or one of the pictures cannot be had or a picture is moved out of
bounds: never a part of a drawing. The pictures drawn for one NFT take at most 8,388,608 bytes together, and one that two
layers have counts once. `image` counts among them where it is shown in place of a drawing, and is left out if it no longer
fits. So a wallet asks for at most 26 files for one NFT: a card, 8 tables, 16 pictures and `image`.

**Numbers** are whole and written in the one way JSON has for them, with no fraction, exponent or zero in front. `a` to `d` count
100,000ths and lie within 1,600,000 of 0; `x` and `y` count hundredths of a pixel and lie within 1,638,400 of 0, also after
a move. `a d - b c` is at least 39,062,500 away from 0. A name or a value that is there twice makes the file none.

### How it is drawn

The point (u, v) of a picture lies at ((a u + c v) / 100,000 + x / 100, (b u + d v) / 100,000 + y / 100) of the drawing, both
counted from the upper left corner. All is reckoned in whole numbers, so that every wallet draws the same: below, `/` rounds
down, and `near(n, m)` is `(n + m / 2) / m`.

A drawing begins with four zeros for each pixel. For each picture, the lowest first, and each pixel (X, Y) of the drawing:

1. Take its middle: `p = 100 X + 50 - x` and `q = 100 Y + 50 - y`.
2. With `s` the sign of `a d - b c` and `D` its size, it is at `U = (d p - c q) s 256000 / D - 128` and
   `V = (a q - b p) s 256000 / D - 128` in the picture, in 256ths of a pixel.
3. It lies between four pixels of the picture: column `U / 256` and the next, row `V / 256` and the next. With `f` the rest of
   `U` by 256, the first column weighs `256 - f` and the next `f`; the rows likewise by `V`. A pixel beside the picture counts
   as clear. For a pixel of red, green, blue and solidity `r`, `g`, `h`, `o`, add `w o r`, `w o g`, `w o h` and `w o 255` to
   four sums, `w` being the product of its column's and its row's weight.
4. Each sum `n` becomes `near(65535 n, 4261478400)`, and the pixel of the drawing, `t`, becomes
   `n + near((65535 - n4) t, 65535)` in each of its four, `n4` being the last of the four.

A picture drawn at its own size on whole pixels stays as it is. One drawn at less than half its size loses thin lines, so it
is best made about as large as it is drawn.

At the end a pixel's solidity is `near(255 t4, 65535)` and each colour `near(255 t, t4)`, or 0 where `t4` is 0.

## Making one

```text
wallet nft-file boats boat.png
wallet nft-file boats table.json
wallet nft-file boats card.json
wallet nft-make <store> <node> boats <card's name> 412 https://files.example/boats/
```

`nft-file` puts files into a folder under their names and prints the names. The pictures go in first, then the tables
and then the card, since each is written with the names of those before; one whose files are not all there is refused.
It stops at the first file it refuses, and those before that one are in the folder. The folder is then served at the
address as it is.

A photograph's file often says where, when and with what it was taken, and an editor's who made it. `nft-file` refuses a
picture that holds more than the picture and names what it found, since anyone can read a file and a name stays in an NFT for good.

`nft-make` checks the card and its pictures again and makes the NFT for the wallet's own public address 0. That address is
the issuer, and its coins alone pay the deposit and the fee, so it is paid something first (`wallet unshield`). The issuer is
what tells an NFT from a copy: anyone can make one with the same card, and it will have another issuer. It makes no second NFT of a number
while the first exists, since nobody could tell the two apart.

`wallet item-list` shows the wallet's NFTs, each with a code, and `wallet item-give <store> <node> <code> <address>` gives
one to another public address.

**By a contract.** Objects whose issuer is a contract are made as its code allows. Code that requires bytes 9 to 72 to be one
card's name binds all it makes to that card, and the card is as fixed as the contract.

## Selling one

```text
wallet offer-make <store> <node> <code> 5 boat.offer
wallet offer-show boat.offer
wallet offer-buy <store> <node> boat.offer
```

`offer-make` moves the NFT to a contract that lets it go to whoever pays the seller the price, or to one buyer named alone, and
writes the offer into a file. Anyone with the file can buy, with no site between: the price and the NFT change hands in one
transaction. `wallet item-list` shows the seller what is offered, and `wallet offer-cancel <store> <node> <code>` takes it back. A token
is offered the same way.

The transaction that offers says so on the chain, so the seller's words are enough to find the offer again. Its field `reveal` holds
the 8 bytes `offer 1` and a zero, the price in smallest units as 8 bytes, the lowest first, and 16 zeros. Its first output carries what
is offered and pays the contract's address; if there is one buyer alone, the second output pays them 0.00001.

The file is text of four lines: `null0z offer 1`; `seller: ` and the address the price is paid to; `key: ` and the hash of the key that takes
the offer back; `made: ` and that transaction without its keys and signatures, in hex. The contract follows from these.
