//! How calls, contracts and what they came to are written as bytes, in a block, on a disk and between a node and its
//! machine: numbers with the lowest byte first, and before many of a thing how many.

use crate::{Contract, Done, Out};
use machine::{Ran, Said};
use std::collections::BTreeMap;
use tx::{Asset, take};

/// A thing with one form as bytes.
pub trait Wire: Sized {
    /// Puts its bytes at the end of `b`.
    fn put(&self, b: &mut Vec<u8>);
    /// Reads one from the front of `b`, or none if there is none.
    fn get(b: &mut &[u8]) -> Option<Self>;
}

impl Wire for u8 {
    fn put(&self, b: &mut Vec<u8>) {
        b.push(*self);
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        take::<1>(b).map(|[byte]| *byte)
    }
}

impl Wire for u64 {
    fn put(&self, b: &mut Vec<u8>) {
        b.extend(self.to_le_bytes());
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        take(b).map(|bytes| Self::from_le_bytes(*bytes))
    }
}

impl<const N: usize> Wire for [u8; N] {
    fn put(&self, b: &mut Vec<u8>) {
        b.extend(self);
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        take(b).copied()
    }
}

impl<A: Wire, B: Wire> Wire for (A, B) {
    fn put(&self, b: &mut Vec<u8>) {
        self.0.put(b);
        self.1.put(b);
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        Some((A::get(b)?, B::get(b)?))
    }
}

impl<T: Wire> Wire for Option<T> {
    fn put(&self, b: &mut Vec<u8>) {
        b.push(u8::from(self.is_some()));
        if let Some(one) = self {
            one.put(b);
        }
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        match u8::get(b)? {
            0 => Some(None),
            1 => T::get(b).map(Some),
            _ => None,
        }
    }
}

impl<T: Wire> Wire for Vec<T> {
    fn put(&self, b: &mut Vec<u8>) {
        (self.len() as u64).put(b);
        for one in self {
            one.put(b);
        }
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        (0..u64::get(b)?).map(|_| T::get(b)).collect()
    }
}

impl<K: Wire + Ord, V: Wire> Wire for BTreeMap<K, V> {
    fn put(&self, b: &mut Vec<u8>) {
        (self.len() as u64).put(b);
        for (key, value) in self {
            key.put(b);
            value.put(b);
        }
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        let all: Vec<(K, V)> = Wire::get(b)?;
        // Each key once and in order, so there is one way to write it.
        all.is_sorted_by(|(one, _), (next, _)| one < next).then(|| all.into_iter().collect())
    }
}

impl Wire for Contract {
    fn put(&self, b: &mut Vec<u8>) {
        self.program.put(b);
        (self.long, (self.coins, self.size)).put(b);
        self.kept.put(b);
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        let (program, ((long, (coins, size)), kept)) = Wire::get(b)?;
        Some(Self { program, long, coins, size, kept })
    }
}

impl Wire for Ran {
    fn put(&self, b: &mut Vec<u8>) {
        self.steps.put(b);
        match &self.said {
            Said::No => b.push(0),
            Said::Yes(wrote, asks) => {
                b.push(1);
                wrote.put(b);
                asks.put(b);
            }
            Said::Unnamed(key) => {
                b.push(2);
                key.put(b);
            }
        }
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        let (steps, said) = <(u64, u8)>::get(b)?;
        let said = match said {
            0 => Said::No,
            1 => Said::Yes(Wire::get(b)?, Wire::get(b)?),
            2 => Said::Unnamed(Wire::get(b)?),
            _ => return None,
        };
        Some(Self { steps, said })
    }
}

impl Wire for bool {
    fn put(&self, b: &mut Vec<u8>) {
        b.push(u8::from(*self));
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        u8::get(b).filter(|byte| *byte < 2).map(|byte| byte == 1)
    }
}

impl Wire for Asset {
    fn put(&self, b: &mut Vec<u8>) {
        b.extend(self.encode());
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        Asset::decode(b)
    }
}

impl Wire for Out {
    fn put(&self, b: &mut Vec<u8>) {
        (self.to, self.coins).put(b);
        self.carries.put(b);
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        let ((to, coins), carries) = Wire::get(b)?;
        Some(Self { to, coins, carries })
    }
}

impl Wire for Done {
    fn put(&self, b: &mut Vec<u8>) {
        (self.yes, self.steps).put(b);
        self.outs.put(b);
        self.made.put(b);
    }

    fn get(b: &mut &[u8]) -> Option<Self> {
        let ((yes, steps), (outs, made)) = Wire::get(b)?;
        Some(Self { yes, steps, outs, made })
    }
}
