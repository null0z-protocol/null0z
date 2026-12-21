//! A contract's code (spec: "Contracts"): a short program that says whether a transaction may be as it is. It reads
//! the transaction and writes nothing, and it moves forward only: it has no loop, ends after at most as many steps
//! as it is long, and moves at most [`WORK`] bytes: two bounds known before it runs, so it needs no fee for gas.
//! What a loop would be for, a rule over every coin of a transaction however many, is an instruction that counts or
//! sums over them all.
//!
//! A value is a whole number of 64 bits or a byte string, on a stack. Anything the table of instructions does not
//! allow refuses the call: a value of the wrong kind, a stack too deep or too shallow, an overflow, a skip past the
//! end. Nothing panics.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use hash::{Digest, Tag, hash};
use keys::TAddr;
use tx::Asset;

/// The most bytes of a contract's code, its first byte among them.
pub const SIZE: usize = tx::CODE;
/// The most values on the stack.
pub const DEEP: usize = 64;
/// The most bytes the stack's values hold together, a number as 8.
pub const HELD: usize = 65_536;
/// The most bytes a call moves: every value put on the stack or taken off counts its size and 1. Steps alone do not
/// bound the work, since one step may hash or copy all that is held.
pub const WORK: usize = 262_144;
/// What looking at one coin counts against [`WORK`], where an instruction looks at every coin spent or made.
pub const SCAN: usize = 4;
/// The most signatures one call checks.
pub const SIGNED: usize = 4;
/// How far under a transaction's own block a block lies before code reads its ID: code that names a height not yet
/// mined is answered by a block nobody chose, and a short change of the chain's end changes no answer.
pub const BURIED: u64 = 6;
/// How far under a transaction's own block code still reads a block's ID: what a node keeps of them.
pub const PAST: u64 = 2_016;
/// The first byte of code of this kind. Another kind can come at a height.
pub const KIND: u8 = 0;

/// The instructions, each one byte, then what it carries.
#[rustfmt::skip]
pub mod op {
    /// Puts the number in the 8 bytes that follow.
    pub const NUMBER: u8    = 0;
    /// Puts the bytes that follow a length of 2 bytes.
    pub const BYTES: u8     = 1;
    /// Puts the value again that lies as deep as the byte that follows says: 0 is the top.
    pub const COPY: u8      = 2;
    /// Takes the top away.
    pub const DROP: u8      = 3;
    /// Changes the places of the top two.
    pub const SWAP: u8      = 4;
    /// The sum of two numbers; refuses on overflow.
    pub const ADD: u8       = 5;
    /// The second less the top; refuses below 0.
    pub const SUB: u8       = 6;
    /// The product; refuses on overflow.
    pub const MUL: u8       = 7;
    /// The second divided by the top; refuses a divisor of 0.
    pub const DIV: u8       = 8;
    /// What that division leaves; refuses a divisor of 0.
    pub const REM: u8       = 9;
    /// Whether the second number is less than the top.
    pub const LESS: u8      = 10;
    /// Whether two values of one kind are the same.
    pub const SAME: u8      = 11;
    /// The other truth. A truth is the number 0 or 1.
    pub const NOT: u8       = 12;
    /// Whether two truths both hold.
    pub const BOTH: u8      = 13;
    /// Whether one of two truths holds.
    pub const EITHER: u8    = 14;
    /// Refuses the call unless the top is true.
    pub const MUST: u8      = 15;
    /// The second byte string with the top after it.
    pub const JOIN: u8      = 16;
    /// Of the byte string third from the top, the part that begins at the second and is as long as the top.
    pub const PART: u8      = 17;
    /// The length of a byte string.
    pub const LENGTH: u8    = 18;
    /// The number 8 bytes are.
    pub const AS_NUMBER: u8 = 19;
    /// A number as 8 bytes.
    pub const AS_BYTES: u8  = 20;
    /// The hash of a byte string, under the contracts' tag.
    pub const HASH: u8      = 21;
    /// Whether the top is the signature of the key third from the top over the 64 bytes second from it.
    pub const SIGNED: u8    = 22;
    /// The call's argument whose place is the top.
    pub const ARG: u8       = 23;
    /// How many arguments the call has.
    pub const ARGS: u8      = 24;
    /// This contract's address.
    pub const CONTRACT: u8  = 25;
    /// The transaction's ID.
    pub const TX: u8        = 26;
    /// The height the transaction is valid from.
    pub const FIRST: u8     = 27;
    /// The ID of the block at the height on top; refuses a block the chain does not show code: one less than
    /// [`BURIED`](super::BURIED) under the transaction's own, or more than [`PAST`](super::PAST) under it.
    pub const BLOCK: u8     = 28;
    /// How many coins the transaction spends (the byte that follows is 0) or makes (1).
    pub const COUNT: u8     = 29;
    /// The address of the coin spent or made whose place is the top.
    pub const ADDRESS: u8   = 30;
    /// Its amount.
    pub const COINS: u8     = 31;
    /// What it carries, as it goes on the wire; no bytes if nothing.
    pub const CARRIES: u8   = 32;
    /// Passes over as many bytes of code as the 2 bytes that follow say.
    pub const SKIP: u8      = 33;
    /// Passes over them if the top is true.
    pub const SKIP_IF: u8   = 34;
    /// Of the coin spent whose place is the top: the ID of the transaction that made it, then its place there as 4
    /// bytes. A coin is spent once, so code that asks for one coin by this says yes once.
    pub const FROM: u8      = 35;
    /// How many of the coins spent (0) or made (1) lie at this contract's address.
    pub const HELD: u8      = 36;
    /// How many of them carry a token or an object of this contract's.
    pub const OURS: u8      = 37;
    /// How many of them carry this contract's token whose name and marks, 17 bytes, are the top.
    pub const OF: u8        = 38;
    /// The sum of that token over them; refuses on overflow.
    pub const TOTAL: u8     = 39;
    /// The height of the block the transaction is in; of the next block, for one that waits. Code that fixes a height
    /// by it says yes at that height alone, so it allows a few heights or its transaction is made again.
    pub const HEIGHT: u8    = 40;
}

/// A public coin as code reads it.
pub struct Coin {
    /// Whose it is.
    pub t_addr: TAddr,
    /// Its amount in smallest units.
    pub value: u64,
    /// The token or object it carries.
    pub carries: Option<Asset>,
    /// For a coin spent, the transaction that made it and its place there.
    pub from: Option<(Digest, u32)>,
}

/// What a contract's code may read: one transaction, and nothing of the chain but the IDs of blocks.
pub struct Call<'a> {
    /// The contract's address.
    pub contract: &'a TAddr,
    /// What the caller hands the code.
    pub args: &'a [Vec<u8>],
    /// The transaction's ID.
    pub tx: &'a Digest,
    /// The height it is valid from.
    pub first: u64,
    /// The height of the block it is in, or of the next block while it waits.
    pub height: u64,
    /// The coins it spends, in its order.
    pub spent: &'a [Coin],
    /// The coins it makes, in its order.
    pub made: &'a [Coin],
    /// The ID of the block at a height, if the chain shows it to code: who calls sees to [`BURIED`] and [`PAST`].
    pub block: &'a dyn Fn(u64) -> Option<Digest>,
}

/// Whether `code` says yes to `call`: it is of this kind, not too long, and runs to its end.
#[must_use]
pub fn allows(code: &[u8], call: &Call) -> bool {
    code.len() <= SIZE && code.split_first().is_some_and(|(kind, code)| *kind == KIND && run(code, call).is_some())
}

#[derive(Clone, PartialEq)]
enum Value {
    Number(u64),
    Bytes(Vec<u8>),
}
use Value::{Bytes, Number};

#[derive(Default)]
struct Stack {
    values: Vec<Value>,
    held: usize,
    work: usize,
}

impl Stack {
    fn push(&mut self, value: Value) -> Option<()> {
        self.held += size(&value);
        self.work += size(&value) + 1;
        self.values.push(value);
        (self.values.len() <= DEEP && self.held <= HELD && self.work <= WORK).then_some(())
    }

    fn pop(&mut self) -> Option<Value> {
        let value = self.values.pop()?;
        self.held -= size(&value);
        self.work += size(&value) + 1;
        Some(value)
    }

    fn number(&mut self) -> Option<u64> {
        match self.pop()? {
            Number(n) => Some(n),
            Bytes(_) => None,
        }
    }

    fn place(&mut self) -> Option<usize> {
        usize::try_from(self.number()?).ok()
    }

    fn bytes(&mut self) -> Option<Vec<u8>> {
        match self.pop()? {
            Bytes(b) => Some(b),
            Number(_) => None,
        }
    }

    fn truth(&mut self) -> Option<bool> {
        let n = self.number()?;
        (n <= 1).then_some(n == 1)
    }
}

fn size(value: &Value) -> usize {
    match value {
        Number(_) => 8,
        Bytes(b) => b.len(),
    }
}

fn run(mut code: &[u8], call: &Call) -> Option<()> {
    let (mut stack, mut signed) = (Stack::default(), 0);
    while let Some((&op, rest)) = code.split_first() {
        code = rest;
        match op {
            op::SKIP | op::SKIP_IF => {
                let far = usize::from(u16::from_le_bytes(*tx::take(&mut code)?));
                if op == op::SKIP || stack.truth()? {
                    code = code.get(far..)?;
                }
            }
            op::MUST => stack.truth()?.then_some(())?,
            op::DROP => drop(stack.pop()?),
            op::SIGNED => {
                signed += 1;
                (signed <= SIGNED).then_some(())?;
                let (signature, word, key) = (stack.bytes()?, stack.bytes()?, stack.bytes()?);
                let holds = keys::contract_verify(
                    key[..].try_into().ok()?,
                    word[..].try_into().ok()?,
                    signature[..].try_into().ok()?,
                );
                stack.push(Number(u64::from(holds)))?;
            }
            _ => {
                let value = match op {
                    op::NUMBER..=op::SWAP => moved(op, &mut code, &mut stack)?,
                    op::ADD..=op::EITHER => counted(op, &mut stack)?,
                    op::JOIN..=op::HASH => cut(op, &mut stack)?,
                    _ => read(op, &mut code, &mut stack, call)?,
                };
                stack.push(value)?;
            }
        }
    }
    Some(())
}

fn moved(op: u8, code: &mut &[u8], stack: &mut Stack) -> Option<Value> {
    Some(match op {
        op::NUMBER => Number(u64::from_le_bytes(*tx::take(code)?)),
        op::BYTES => {
            let long = usize::from(u16::from_le_bytes(*tx::take(code)?));
            let (bytes, rest) = code.split_at_checked(long)?;
            *code = rest;
            Bytes(bytes.to_vec())
        }
        op::COPY => {
            let deep = usize::from(tx::take::<1>(code)?[0]);
            stack.values.iter().rev().nth(deep)?.clone()
        }
        _ => {
            let (top, second) = (stack.pop()?, stack.pop()?);
            stack.push(top)?;
            second
        }
    })
}

fn counted(op: u8, stack: &mut Stack) -> Option<Value> {
    if op == op::SAME {
        let (b, a) = (stack.pop()?, stack.pop()?);
        let alike = matches!((&a, &b), (Number(_), Number(_)) | (Bytes(_), Bytes(_)));
        return alike.then_some(Number(u64::from(a == b)));
    }
    if op >= op::NOT {
        let b = stack.truth()?;
        let holds = match op {
            op::NOT => !b,
            op::BOTH => stack.truth()? && b,
            _ => stack.truth()? || b,
        };
        return Some(Number(u64::from(holds)));
    }
    let (b, a) = (stack.number()?, stack.number()?);
    Some(Number(match op {
        op::ADD => a.checked_add(b)?,
        op::SUB => a.checked_sub(b)?,
        op::MUL => a.checked_mul(b)?,
        op::DIV => a.checked_div(b)?,
        op::REM => a.checked_rem(b)?,
        _ => u64::from(a < b),
    }))
}

fn cut(op: u8, stack: &mut Stack) -> Option<Value> {
    Some(match op {
        op::JOIN => {
            let (b, a) = (stack.bytes()?, stack.bytes()?);
            Bytes([a, b].concat())
        }
        op::PART => {
            let (long, from, bytes) = (stack.place()?, stack.place()?, stack.bytes()?);
            Bytes(bytes.get(from..from.checked_add(long)?)?.to_vec())
        }
        op::LENGTH => Number(u64::try_from(stack.bytes()?.len()).ok()?),
        op::AS_NUMBER => Number(u64::from_le_bytes(stack.bytes()?[..].try_into().ok()?)),
        op::AS_BYTES => Bytes(stack.number()?.to_le_bytes().to_vec()),
        _ => Bytes(hash(Tag::Contract, &[&stack.bytes()?]).to_vec()),
    })
}

fn read(op: u8, code: &mut &[u8], stack: &mut Stack, call: &Call) -> Option<Value> {
    let mut coins = || match tx::take::<1>(code)?[0] {
        0 => Some(call.spent),
        1 => Some(call.made),
        _ => None,
    };
    Some(match op {
        op::ARG => Bytes(call.args.get(stack.place()?)?.clone()),
        op::ARGS => Number(u64::try_from(call.args.len()).ok()?),
        op::CONTRACT => Bytes(call.contract.to_vec()),
        op::TX => Bytes(call.tx.to_vec()),
        op::FIRST => Number(call.first),
        op::HEIGHT => Number(call.height),
        op::BLOCK => Bytes((call.block)(stack.number()?)?.to_vec()),
        op::COUNT => Number(u64::try_from(coins()?.len()).ok()?),
        op::ADDRESS => Bytes(coins()?.get(stack.place()?)?.t_addr.to_vec()),
        op::COINS => Number(coins()?.get(stack.place()?)?.value),
        op::CARRIES => Bytes(coins()?.get(stack.place()?)?.carries.as_ref().map_or(vec![], Asset::encode)),
        op::HELD..=op::TOTAL => {
            let coins = coins()?;
            stack.work += SCAN * coins.len();
            let ours = |coin: &&Coin| coin.carries.as_ref().is_some_and(|asset| issuer(asset) == call.contract);
            let amounts = |named: Vec<u8>| {
                coins.iter().filter_map(move |coin| match &coin.carries {
                    Some(Asset::Token(token, amount)) if token.issuer == *call.contract => {
                        (named.split_first_chunk() == Some((&token.name, &[token.marks][..]))).then_some(*amount)
                    }
                    _ => None,
                })
            };
            let many = |n: usize| u64::try_from(n).ok();
            Number(match op {
                op::HELD => many(coins.iter().filter(|coin| coin.t_addr == *call.contract).count())?,
                op::OURS => many(coins.iter().filter(ours).count())?,
                op::OF => many(amounts(stack.bytes()?).count())?,
                _ => amounts(stack.bytes()?).try_fold(0u64, u64::checked_add)?,
            })
        }
        op::FROM => {
            let (made, place) = call.spent.get(stack.place()?)?.from?;
            Bytes([&made[..], &place.to_le_bytes()].concat())
        }
        _ => return None,
    })
}

fn issuer(asset: &Asset) -> &TAddr {
    match asset {
        Asset::Token(token, _) => &token.issuer,
        Asset::Object { issuer, .. } => issuer,
    }
}

#[cfg(test)]
mod tests;
