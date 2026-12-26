//! The machine a full contract runs on (spec: "Full contracts"): a program in WebAssembly, read step by step, never made
//! into machine code. It sees the words it is called with and what the call named of the contract's store beforehand. It
//! says no, or yes with what it keeps from now on and what it asks the chain to do.
//!
//! Every limit is a number and counted. Nothing ends because a computer is short of time or memory: two nodes would
//! answer differently. Where a computer is, the call has no answer at all ([`Broken`]) and the node has to stop.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use hash::{Tag, hash};
use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use wasmi::errors::{ErrorKind, MemoryError, TableError};
use wasmi::{
    Caller, CompilationMode, Config, EnforcedLimits, Engine, Error, Extern, ExternType, Linker, Module, Store,
    StoreLimits, StoreLimitsBuilder, TrapCode, TypedFunc,
};

/// The most bytes of a program.
pub const SIZE: usize = 131_072;
/// The most memory of a program, in pages of 64 kB. It has it all from the start: whether more can be had while it runs
/// depends on the computer.
pub const PAGES: u64 = 64;
/// The most bytes of a key of the store.
pub const KEY: usize = 128;
/// The most bytes under a key: what a block's calls name is held in memory all at once.
pub const VALUE: usize = 1_024;
/// The most bytes one call hands back: every key and value it keeps, and every request.
pub const ROOM: usize = 262_144;
/// The most calls within one another inside a program, and the bytes their values take together.
const DEEP: usize = 1_000;
const STACK: usize = 1_000_000;

/// What the machine does not count by itself, in steps.
#[rustfmt::skip]
mod price {
    /// Making the machine for a call.
    pub const CALL: u64 = 10_000;
    /// Each key a call names, and each byte of it and of what lies there.
    pub const NAMED: u64 = 500;
    /// Each page of the program's memory.
    pub const PAGE: u64 = 6_000;
    /// Asking the chain for anything, and each byte that goes over.
    pub const ASK: u64  = 100;
    pub const BYTE: u64 = 1;
    /// Each byte the program hands back, which is held in memory until the block's calls are done.
    pub const BACK: u64 = 16;
    /// A hash, and each byte of what is hashed.
    pub const HASH: u64 = 450;
    pub const HASHED: u64 = 4;
}

/// What lies under each key of a contract's store that a call named: nothing, or some bytes.
pub type Kept = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// A program that was read and may be called.
pub struct Program {
    module: Module,
    linker: Linker<Here>,
    /// What each call costs before its first step.
    begins: u64,
}

/// A call that has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// The steps it took.
    pub steps: u64,
    /// What it said.
    pub said: Said,
}

/// What a program said to a call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// Yes: what lies under each key it wrote from now on, and what the chain is to do, in this order.
    Yes(Kept, Vec<Vec<u8>>),
    /// No, or it did not come to an end.
    No,
    /// It read or wrote this key, which the call did not name. To the chain that is a no; a wallet names it and tries again.
    Unnamed(Vec<u8>),
}

/// This computer could not run the call, for want of memory. Another can, so it is no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Broken;

/// What a program reaches of the chain while it runs.
struct Here {
    kept: Kept,
    wrote: Kept,
    asks: Vec<Vec<u8>>,
    room: usize,
    unnamed: Option<Vec<u8>>,
    limits: StoreLimits,
}

type Asked<T> = Result<T, Error>;
type Does = TypedFunc<u32, u32>;

impl Here {
    /// What lies under a key by now, if the call named it or the program wrote it.
    fn under(&self, key: &[u8]) -> Option<&Option<Vec<u8>>> {
        self.wrote.get(key).or_else(|| self.kept.get(key))
    }
}

impl Program {
    /// Reads a program. None if it is too long, is not of the first standard, has numbers with a point, asks for anything but
    /// the chain's four, or lacks its three: `memory`, which cannot grow; `place`, which is told how long the words are and
    /// says where to put them; and `run`, which is told so too and says 1 for yes.
    ///
    /// # Errors
    /// [`Broken`] if this computer has not the memory for it.
    pub fn read(bytes: &[u8]) -> Result<Option<Self>, Broken> {
        match no_fault(Err(Error::new("a fault")), || Self::reads(bytes)) {
            Err(why) if short(&why) => Err(Broken),
            read => Ok(read.ok()),
        }
    }

    fn reads(bytes: &[u8]) -> Asked<Self> {
        let not = || Error::new("not such a program");
        (bytes.len() <= SIZE).then_some(()).ok_or_else(not)?;
        let engine = engine();
        let module = Module::new(&engine, bytes)?;
        let Some(ExternType::Memory(memory)) = module.get_export("memory") else { return Err(not()) };
        let pages = memory.maximum().filter(|most| *most <= PAGES && *most == memory.minimum()).ok_or_else(not)?;
        let begins = price::CALL + pages * price::PAGE + bytes.len() as u64 * price::BYTE;
        let program = Self { linker: chain(&engine)?, module, begins };
        // Whatever could fail before the first step fails here, and not in a block.
        program.starts(&mut program.store(Kept::new()))?;
        Ok(program)
    }

    /// Calls it with these words and what the call named of its store, for at most so many steps.
    ///
    /// # Errors
    /// [`Broken`] if this computer has not the memory for it.
    pub fn run(&self, words: &[u8], named: Kept, most: u64) -> Result<Ran, Broken> {
        let no = Ran { steps: most, said: Said::No };
        no_fault(Ok(no.clone()), || self.runs(words, named, most, no))
    }

    fn runs(&self, words: &[u8], named: Kept, most: u64, no: Ran) -> Result<Ran, Broken> {
        let long: usize = named.iter().map(|(key, value)| key.len() + value.as_ref().map_or(0, Vec::len)).sum();
        let handed = (words.len() + long) as u64 * price::BYTE + named.len() as u64 * price::NAMED;
        let Some(left) = most.checked_sub(self.begins + handed) else { return Ok(no) };
        let mut store = self.store(named);
        let ended = store.set_fuel(left).and_then(|()| self.answers(&mut store, words));
        let steps = most - store.get_fuel().map_err(|_| Broken)?;
        let here = store.into_data();
        let said = match ended {
            Ok(true) => Said::Yes(here.wrote, here.asks),
            Err(why) if short(&why) => return Err(Broken),
            _ => here.unnamed.map_or(Said::No, Said::Unnamed),
        };
        Ok(Ran { steps, said })
    }

    fn store(&self, kept: Kept) -> Store<Here> {
        let limits = StoreLimitsBuilder::new().instances(1).memories(1).tables(1).table_elements(1_000).build();
        let here = Here { kept, wrote: Kept::new(), asks: vec![], room: ROOM, unnamed: None, limits };
        let mut store = Store::new(self.module.engine(), here);
        store.limiter(|here| &mut here.limits);
        store
    }

    fn starts(&self, store: &mut Store<Here>) -> Asked<(Does, Does, wasmi::Memory)> {
        let instance = self.linker.instantiate_and_start(&mut *store, &self.module)?;
        let memory = instance.get_memory(&*store, "memory").ok_or_else(|| Error::new("no memory"))?;
        Ok((instance.get_typed_func(&*store, "place")?, instance.get_typed_func(&*store, "run")?, memory))
    }

    fn answers(&self, store: &mut Store<Here>, words: &[u8]) -> Asked<bool> {
        let (place, run, memory) = self.starts(store)?;
        let long = u32::try_from(words.len()).map_err(|_| Error::new("too many words"))?;
        let at = place.call(&mut *store, long)?;
        memory.write(&mut *store, at as usize, words).map_err(|_| outside())?;
        Ok(run.call(store, long)? == 1)
    }
}

/// What `does` gives, or `else_` if it panics: a fault in the code that reads or runs a program is there on every computer,
/// and one transaction must not end the machine on all of them.
fn no_fault<T>(else_: T, does: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(does)).unwrap_or(else_)
}

/// Whether a program was not read or did not end for want of this computer's memory, which says nothing of the program.
/// Whatever else is wrong is wrong on every computer.
fn short(why: &Error) -> bool {
    match why.kind() {
        ErrorKind::TrapCode(TrapCode::OutOfSystemMemory)
        | ErrorKind::Memory(MemoryError::OutOfSystemMemory)
        | ErrorKind::Table(TableError::OutOfSystemMemory) => true,
        // The machine keeps the name of this error to itself.
        ErrorKind::Translation(why) => format!("{why:?}") == "OutOfSystemMemory",
        _ => false,
    }
}

fn engine() -> Engine {
    let mut config = Config::default();
    config.consume_fuel(true).floats(false).allow_start_fn(false).compilation_mode(CompilationMode::Eager);
    config.wasm_multi_memory(false).wasm_reference_types(false).wasm_tail_call(false).wasm_extended_const(false);
    config.wasm_multi_value(false).wasm_saturating_float_to_int(false).enforced_limits(EnforcedLimits::strict());
    config.set_max_recursion_depth(DEEP).set_max_stack_height(STACK);
    Engine::new(&config)
}

/// What the chain does for a program: reads its store, writes it, takes a request, and hashes.
fn chain(engine: &Engine) -> Asked<Linker<Here>> {
    let mut linker = Linker::new(engine);
    linker.func_wrap("chain", "get", get)?.func_wrap("chain", "set", set)?;
    linker.func_wrap("chain", "ask", ask)?.func_wrap("chain", "hash", hashes)?;
    Ok(linker)
}

/// How long the value under a key is, the value itself put at `to` if it is not longer than `most`; [`u32::MAX`] if there is
/// none.
fn get(mut caller: Caller<'_, Here>, key: u32, key_long: u32, to: u32, most: u32) -> Asked<u32> {
    let key = read_key(&mut caller, key, key_long)?;
    let long = match caller.data().under(&key) {
        Some(Some(value)) => u32::try_from(value.len()).map_err(|_| outside())?,
        Some(None) => return Ok(u32::MAX),
        None => return Err(unnamed(&mut caller, key)),
    };
    if long <= most {
        // Paid for before it is copied.
        pays(&mut caller, u64::from(long) * price::BYTE)?;
        let value = caller.data().under(&key).cloned().flatten().unwrap_or_default();
        write(&mut caller, to, &value)?;
    }
    Ok(long)
}

/// Keeps a value under a key from now on, or nothing if it has no bytes.
fn set(mut caller: Caller<'_, Here>, key: u32, key_long: u32, from: u32, long: u32) -> Asked<()> {
    let key = read_key(&mut caller, key, key_long)?;
    if caller.data().under(&key).is_none() {
        return Err(unnamed(&mut caller, key));
    }
    if long as usize > VALUE {
        return Err(Error::new("a value too long"));
    }
    let value = hands(&mut caller, key.len(), from, long)?;
    caller.data_mut().wrote.insert(key, (!value.is_empty()).then_some(value));
    Ok(())
}

/// Asks the chain for something, which it does once the program has said yes.
fn ask(mut caller: Caller<'_, Here>, from: u32, long: u32) -> Asked<()> {
    let request = hands(&mut caller, 0, from, long)?;
    caller.data_mut().asks.push(request);
    Ok(())
}

/// Puts the 64 bytes of the hash at `to`.
fn hashes(mut caller: Caller<'_, Here>, from: u32, long: u32, to: u32) -> Asked<()> {
    pays(&mut caller, price::HASH + u64::from(long) * price::HASHED)?;
    let what = bytes(&caller, from, long)?;
    write(&mut caller, to, &hash(Tag::Contract, &[&what]))
}

fn read_key(caller: &mut Caller<'_, Here>, at: u32, long: u32) -> Asked<Vec<u8>> {
    pays(caller, price::ASK + u64::from(long) * price::BYTE)?;
    if long as usize > KEY {
        return Err(Error::new("a key too long"));
    }
    bytes(caller, at, long)
}

/// Bytes that leave the program, counted against [`ROOM`] with `beside` more.
fn hands(caller: &mut Caller<'_, Here>, beside: usize, from: u32, long: u32) -> Asked<Vec<u8>> {
    pays(caller, price::ASK + u64::from(long) * price::BACK)?;
    let room = caller.data().room.checked_sub(beside).and_then(|room| room.checked_sub(long as usize));
    caller.data_mut().room = room.ok_or_else(|| Error::new("more than a call may hand back"))?;
    bytes(caller, from, long)
}

fn pays(caller: &mut Caller<'_, Here>, steps: u64) -> Asked<()> {
    let left = caller.get_fuel()?.checked_sub(steps).ok_or(TrapCode::OutOfFuel)?;
    caller.set_fuel(left)
}

fn memory(caller: &Caller<'_, Here>) -> Asked<wasmi::Memory> {
    caller.get_export("memory").and_then(Extern::into_memory).ok_or_else(outside)
}

fn bytes(caller: &Caller<'_, Here>, at: u32, long: u32) -> Asked<Vec<u8>> {
    let (from, long) = (at as usize, long as usize);
    let all = memory(caller)?;
    let part = from.checked_add(long).and_then(|to| all.data(caller).get(from..to));
    Ok(part.ok_or_else(outside)?.to_vec())
}

fn write(caller: &mut Caller<'_, Here>, at: u32, what: &[u8]) -> Asked<()> {
    memory(caller)?.write(caller, at as usize, what).map_err(|_| outside())
}

fn unnamed(caller: &mut Caller<'_, Here>, key: Vec<u8>) -> Error {
    caller.data_mut().unnamed = Some(key);
    Error::new("a key the call did not name")
}

fn outside() -> Error {
    Error::new("outside the memory")
}

#[cfg(test)]
mod tests;
