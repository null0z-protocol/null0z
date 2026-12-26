//! A pool of coins and a token, out of which anyone has the one for the other. The more is taken out of one, the dearer it
//! gets: the two amounts multiplied never get less. Three parts of a thousand of what is paid in stay in the pool, which
//! belongs to those who filled it, by their shares, a token of the pool's own.
//!
//! A call gives the pool's token, its shares or neither, on a [`DEPOSIT`] of coins that lies under what comes back.
//! Its words are a byte for what is wanted. The least that has to come back is said in the call itself, and the chain sees
//! to it:
//!
//! | Words | Given | What comes back |
//! |---|---|---|
//! | 0 | coins and the token | shares: at first the coins less [`NOBODYS`], then as many more as there are more coins |
//! | 1 | shares | that part of both |
//! | 2 | coins, or the token | the other |

#![no_std]

use chain::{Call, DEPOSIT, Thing, Token, destroy, get, issue, number, pay, set};

chain::program!(pool);

/// The first shares, which nobody gets. Without them whoever fills a pool with next to nothing can swap so much into it
/// that one share is worth more than what the next one brings, whose part is then rounded away.
const NOBODYS: u64 = 1_000;

/// What the pool has. The chain counts it too; what somebody sends beside a call is not in it.
struct Pool {
    token: Token,
    coins: u64,
    tokens: u64,
    shares: u64,
}

impl Pool {
    fn kept() -> Option<Self> {
        let b = &mut &get(b"pool")?[..];
        Some(Self { token: Token::decode(b)?, coins: number(b)?, tokens: number(b)?, shares: number(b)? })
    }

    fn keep(&self) {
        let numbers = [self.coins, self.tokens, self.shares].map(u64::to_le_bytes);
        set(b"pool", &[&self.token.encode()[..], &numbers.concat()].concat());
    }
}

fn pool(call: &Call) -> Option<()> {
    let given = call.coins.checked_sub(DEPOSIT)?;
    let shares = |amount| {
        let name = *b"shares\0\0\0\0\0\0\0\0\0\0";
        Thing::Token(Token { issuer: call.me, name, marks: 0, places: 8 }, amount)
    };
    match (&call.words[..], &call.gives[..], Pool::kept()) {
        ([0], &[Thing::Token(token, tokens)], None) => {
            Pool { token, coins: given, tokens, shares: given }.keep();
            issue(None, DEPOSIT, &shares(given.checked_sub(NOBODYS)?));
        }
        ([0], &[Thing::Token(token, tokens)], Some(mut pool)) => {
            // As many tokens as there are for so many coins, or more: those are everybody's.
            let enough = u128::from(tokens) * u128::from(pool.coins) >= u128::from(given) * u128::from(pool.tokens);
            let new = part(given, pool.shares, pool.coins)?;
            (token == pool.token && enough).then_some(())?;
            pool.coins += given;
            pool.tokens += tokens;
            pool.shares += new;
            pool.keep();
            issue(None, DEPOSIT, &shares(new));
        }
        ([1], &[Thing::Token(_, gone)], Some(mut pool)) => {
            let (coins, tokens) = (part(gone, pool.coins, pool.shares)?, part(gone, pool.tokens, pool.shares)?);
            (given == 0).then_some(())?;
            pool.coins -= coins;
            pool.tokens -= tokens;
            pool.shares -= gone;
            pool.keep();
            // The chain lets a contract destroy only what it issued itself, and this one issues nothing but its shares.
            destroy(&call.gives[0]);
            pay(None, DEPOSIT, Some(&Thing::Token(pool.token, tokens)));
            // On their own: a wallet counts what lies under a token as the token's.
            pay(None, coins, None);
        }
        ([2], &[], Some(mut pool)) => {
            let got = for_it(given, pool.coins, pool.tokens)?;
            pool.coins += given;
            pool.tokens -= got;
            pool.keep();
            pay(None, DEPOSIT, Some(&Thing::Token(pool.token, got)));
        }
        ([2], &[Thing::Token(token, paid)], Some(mut pool)) => {
            let got = for_it(paid, pool.tokens, pool.coins)?;
            (token == pool.token && given == 0).then_some(())?;
            pool.tokens += paid;
            pool.coins -= got;
            pool.keep();
            pay(None, DEPOSIT + got, None);
        }
        _ => return None,
    }
    Some(())
}

/// `of` times `part`, over `whole`, what is left of a unit staying in the pool.
fn part(part: u64, of: u64, whole: u64) -> Option<u64> {
    u64::try_from(u128::from(part) * u128::from(of) / u128::from(whole)).ok()
}

/// What `paid` of the one, of which there is `has`, gets of the other, of which there is `other`.
fn for_it(paid: u64, has: u64, other: u64) -> Option<u64> {
    let worth = u128::from(paid) * 997;
    u64::try_from(worth.checked_mul(other.into())? / (u128::from(has) * 1_000 + worth)).ok()
}
