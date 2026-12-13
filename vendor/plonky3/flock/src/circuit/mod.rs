//! Boolean circuits as gate lists: an R1CS over GF(2) whose matrices are never built.
//!
//! One instance's witness has `2^k_log` bits: input ports, output ports, the constant one, the products, zero padding.

mod builder;
mod composite;
mod wire;

use alloc::borrow::Cow;
use alloc::vec::Vec;
use core::ops::Range;

pub use builder::Builder;
pub use composite::Part;
use p3_field::Field;
use p3_keccak::Shake256Hash;
use p3_maybe_rayon::prelude::*;
use p3_symmetric::CryptographicHasher;
pub use wire::{Wire, Word};

/// Gates a digest chunk encodes and hashes on its own.
const DIGEST_GATES: usize = 1 << 12;

/// One gate; a gate's index is its wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Gate {
    /// Committed free wire at a slot, with row `z[s] * 1 = z[s]`.
    Free(u32),
    /// Uncommitted sum of two wires: no row.
    Xor(u32, u32),
    /// Product committed at a slot, with row `x * y = z[s]`.
    And(u32, u32, u32),
    /// Affine wire committed at a slot, with row `x * 1 = z[s]`.
    Copy(u32, u32),
}

/// A slot or gate index as stored in a gate.
///
/// # Panics
///
/// - The index does not fit in 32 bits.
fn slot(index: usize) -> u32 {
    u32::try_from(index).expect("circuit index fits in 32 bits")
}

/// Where word `word` of an instance of `2^k_log` bits sits once every word has a free word beside it.
///
/// The pair's side is the word's top index bit: a pair fixed by its low index bits, or by its high ones, then
/// holds circuit words and free words both, which is what the opening's cells need (`zk_rank`).
pub(crate) const fn padded_word(k_log: usize, word: usize) -> usize {
    2 * word + (word >> (k_log - 7))
}

/// A port of a circuit, by its index among the inputs or among the outputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Port {
    /// An input port.
    Input(usize),
    /// An output port.
    Output(usize),
}

/// A finished gate list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Circuit {
    /// Gates in order.
    gates: Vec<Gate>,
    /// Slot of the constant one.
    const_pos: usize,
    /// Bits per instance, as a power of two.
    k_log: usize,
    /// Slots before the zero padding.
    useful_bits: usize,
    /// Words the input ports span.
    n_input_words: usize,
    /// Each input port's words.
    inputs: Vec<Range<usize>>,
    /// Each output port's words, after the inputs'.
    outputs: Vec<Range<usize>>,
    /// The kinds of a composite; none for a circuit built from gates.
    parts: Vec<Part>,
    /// SHAKE256 (512 bits) of the encoding, the one binding of the circuit every transcript absorbs.
    digest: [u8; 64],
}

impl Circuit {
    /// Seal a gate list, hashing its encoding once.
    ///
    /// The constant sits right after the last port.
    fn new(
        gates: Vec<Gate>,
        inputs: Vec<Range<usize>>,
        outputs: Vec<Range<usize>>,
        k_log: usize,
        useful_bits: usize,
    ) -> Self {
        let n_input_words = inputs.last().map_or(0, |r| r.end);
        let port_words = outputs.last().map_or(n_input_words, |r| r.end);
        let mut circuit = Self {
            gates,
            const_pos: 64 * port_words,
            k_log,
            useful_bits,
            n_input_words,
            inputs,
            outputs,
            parts: Vec::new(),
            digest: [0; 64],
        };
        circuit.digest = circuit.compute_digest();
        circuit
    }

    /// Gates of a circuit built from gates.
    pub(crate) fn num_gates(&self) -> usize {
        self.gates.len()
    }

    /// Bits per instance, as a power of two.
    #[must_use]
    pub const fn k_log(&self) -> usize {
        self.k_log
    }

    /// Slots that carry data; the rest are zero.
    #[must_use]
    pub const fn useful_bits(&self) -> usize {
        self.useful_bits
    }

    /// Slot of the constant one.
    #[must_use]
    pub const fn const_pos(&self) -> usize {
        self.const_pos
    }

    /// Words the input ports span.
    #[must_use]
    pub const fn n_input_words(&self) -> usize {
        self.n_input_words
    }

    /// A port's words in an instance, or none if the circuit has no such port.
    #[must_use]
    pub fn port(&self, port: Port) -> Option<Range<usize>> {
        match port {
            Port::Input(i) => self.inputs.get(i),
            Port::Output(i) => self.outputs.get(i),
        }
        .cloned()
    }

    /// SHAKE256 (512 bits) of the circuit's injective encoding.
    #[must_use]
    pub const fn digest(&self) -> &[u8; 64] {
        &self.digest
    }

    /// The circuit with a free word beside each of its words, for a proof that hides (`hidden.rs`).
    ///
    /// A free word is read by no gate, so the prover fills it at random. A kind comes out of at least
    /// `2^log_bits` bits, the rest of it free words: a small kind hides nothing (`hidden::kind_log_bits`). A
    /// composite pads each of its kinds. The ports are not carried over: name the padded words through
    /// [`Self::padded_at`].
    #[must_use]
    pub fn padded(&self, log_bits: usize) -> Self {
        if !self.parts.is_empty() {
            let kinds = self
                .parts
                .iter()
                .map(|part| (part.kind().padded(log_bits), part.log_copies()));
            return Self::composite(kinds.collect());
        }
        let wide = self.k_log.max(log_bits.saturating_sub(1));
        let at = |s: u32| slot(64 * padded_word(wide, s as usize / 64) + s as usize % 64);
        let mut gates: Vec<Gate> = self
            .gates
            .iter()
            .map(|&gate| match gate {
                Gate::Free(s) => Gate::Free(at(s)),
                Gate::Xor(..) => gate,
                Gate::And(x, y, s) => Gate::And(x, y, at(s)),
                Gate::Copy(x, s) => Gate::Copy(x, at(s)),
            })
            .collect();
        for word in self.padded_free(log_bits) {
            gates.extend((64 * word..64 * word + 64).map(|s| Gate::Free(slot(s))));
        }
        let mut circuit = Self {
            gates,
            const_pos: at(slot(self.const_pos)) as usize,
            k_log: wide + 1,
            useful_bits: 2 << wide,
            n_input_words: 0,
            inputs: Vec::new(),
            outputs: Vec::new(),
            parts: Vec::new(),
            digest: [0; 64],
        };
        circuit.digest = circuit.compute_digest();
        circuit
    }

    /// The bits of an instance of the padded circuit, as a power of two.
    #[must_use]
    pub fn padded_k_log(&self, log_bits: usize) -> usize {
        let wide = |kind: &Self| kind.k_log.max(log_bits.saturating_sub(1)) + 1;
        if self.parts.is_empty() {
            return wide(self);
        }
        let parts = self.parts.iter();
        let bits: usize = parts
            .map(|part| 1usize << (wide(part.kind()) + part.log_copies()))
            .sum();
        bits.next_power_of_two().trailing_zeros() as usize
    }

    /// Where a word of an instance sits in the padded circuit; none for a word of no kind of a composite.
    #[must_use]
    pub fn padded_at(&self, log_bits: usize, word: usize) -> Option<usize> {
        let wide = |kind: &Self| kind.k_log.max(log_bits.saturating_sub(1));
        if self.parts.is_empty() {
            return Some(padded_word(wide(self), word));
        }
        // The padded parts follow each other as these do, each kind as wide as its padding makes it.
        let mut first = 0;
        for part in &self.parts {
            let (kind, within) = (part.kind(), word.wrapping_sub(part.first_word()));
            let words = 1usize << (kind.k_log - 6);
            if word >= part.first_word() && within >> part.log_copies() < words {
                let copy = (within / words) << (wide(kind) - 5);
                return Some(first + copy + padded_word(wide(kind), within % words));
            }
            first += 1usize << (wide(kind) - 5 + part.log_copies());
        }
        None
    }

    /// The free words of an instance of the padded circuit, ascending.
    pub(crate) fn padded_free(&self, log_bits: usize) -> Vec<usize> {
        let words = 1usize << (self.padded_k_log(log_bits) - 6);
        let mut free = alloc::vec![false; words];
        let (mut first, wide) = (0, |kind: &Self| kind.k_log.max(log_bits.saturating_sub(1)));
        if self.parts.is_empty() {
            free.fill(true);
        }
        for part in &self.parts {
            let len = 1usize << (wide(part.kind()) - 5 + part.log_copies());
            free[first..first + len].fill(true);
            first += len;
        }
        for word in 0..1usize << (self.k_log - 6) {
            if let Some(at) = self.padded_at(log_bits, word) {
                free[at] = false;
            }
        }
        (0..words).filter(|&word| free[word]).collect()
    }

    /// One instance's output port words, read from its packed `z`.
    ///
    /// # Panics
    ///
    /// - The instance is narrower than its ports.
    #[must_use]
    pub fn output_words<'a>(&self, z: &'a [u64]) -> &'a [u64] {
        // Output ports sit between the inputs and the constant.
        &z[self.n_input_words..self.const_pos / 64]
    }

    /// Committed products, the R1CS rows that are not ports or the constant.
    #[must_use]
    pub fn num_ands(&self) -> usize {
        let own = self
            .gates
            .iter()
            .filter(|g| matches!(g, Gate::And(..)))
            .count();
        own + self
            .parts
            .iter()
            .map(|part| part.kind().num_ands() << part.log_copies())
            .sum::<usize>()
    }

    /// The gates in order; a composite's are written out for the call.
    pub(crate) fn gates(&self) -> Cow<'_, [Gate]> {
        if self.parts.is_empty() {
            Cow::Borrowed(&self.gates)
        } else {
            Cow::Owned(self.flat())
        }
    }

    /// SHAKE256 (512 bits) of the shape, then of the digests of fixed chunks of gates, or of a composite's kinds.
    ///
    /// The shape counts the gates and every gate has a fixed width, so the encoding is injective.
    ///
    /// The chunks hash in parallel, so binding a large circuit costs little.
    fn compute_digest(&self) -> [u8; 64] {
        let mut chunks: Vec<[u8; 64]> = self
            .gates
            .par_chunks(DIGEST_GATES)
            .map(|gates| {
                let mut bytes = Vec::with_capacity(13 * gates.len());
                encode_gates(gates, &mut bytes);
                Shake256Hash.hash_slice(&bytes)
            })
            .collect();
        // A composite has no gates of its own: it is its kinds and how many of each, in order.
        for part in &self.parts {
            let copies = (part.log_copies() as u64).to_be_bytes();
            chunks.push(Shake256Hash.hash_iter_slices([part.kind().digest().as_slice(), &copies]));
        }
        let mut shape = Vec::with_capacity(40);
        for v in [
            self.k_log,
            self.const_pos,
            self.useful_bits,
            self.n_input_words,
            self.gates.len(),
        ] {
            shape.extend_from_slice(&(v as u64).to_be_bytes());
        }
        Shake256Hash.hash_iter_slices(
            core::iter::once(shape.as_slice()).chain(chunks.iter().map(|c| c.as_slice())),
        )
    }

    /// One instance's packed `z`, `A z` and `B z`, by one walk on bits.
    ///
    /// This is the reference every faster generator is tested against.
    ///
    /// # Panics
    ///
    /// - The input or a table has the wrong length.
    #[cfg(test)]
    pub(crate) fn witness_instance(
        &self,
        inputs: &[u64],
        z: &mut [u64],
        az: &mut [u64],
        bz: &mut [u64],
    ) {
        assert_eq!(inputs.len(), self.n_input_words, "input words");
        let words = (1 << self.k_log) / 64;
        for table in [&mut *z, &mut *az, &mut *bz] {
            assert_eq!(table.len(), words, "table words");
            table.fill(0);
        }
        let set =
            |buf: &mut [u64], s: u32, v: bool| buf[s as usize / 64] |= u64::from(v) << (s % 64);

        // Wire i is gate i's value.
        let mut wires: Vec<bool> = Vec::new();
        for &gate in self.gates().iter() {
            let v = match gate {
                Gate::Free(s) => {
                    let v = s as usize == self.const_pos
                        || (inputs[s as usize / 64] >> (s % 64)) & 1 == 1;
                    set(z, s, v);
                    set(az, s, v);
                    set(bz, s, true);
                    v
                }
                Gate::Xor(x, y) => wires[x as usize] ^ wires[y as usize],
                Gate::And(x, y, s) => {
                    let (x, y) = (wires[x as usize], wires[y as usize]);
                    set(z, s, x & y);
                    set(az, s, x);
                    set(bz, s, y);
                    x & y
                }
                Gate::Copy(x, s) => {
                    let v = wires[x as usize];
                    set(z, s, v);
                    set(az, s, v);
                    set(bz, s, true);
                    v
                }
            };
            wires.push(v);
        }
    }

    /// Every committed row's `(A_0 w, B_0 w)` entries over a characteristic-two field, by one forward walk.
    ///
    /// Rows no gate commits are zero on both sides and are not visited.
    ///
    /// # Panics
    ///
    /// - The vector has the wrong length.
    #[cfg(test)]
    pub(crate) fn walk_rows<V: Field>(&self, w: &[V], mut row: impl FnMut(usize, V, V)) {
        assert_eq!(w.len(), 1 << self.k_log, "one entry per slot");
        // B reads the constant on port and copy rows.
        let wc = w[self.const_pos];

        // Each wire carries its column combination; a committed wire is its own column.
        let mut wires: Vec<V> = Vec::new();
        for &gate in self.gates().iter() {
            let v = match gate {
                Gate::Free(s) => {
                    let s = s as usize;
                    row(s, w[s], wc);
                    w[s]
                }
                Gate::Xor(x, y) => wires[x as usize] + wires[y as usize],
                Gate::And(x, y, s) => {
                    let s = s as usize;
                    row(s, wires[x as usize], wires[y as usize]);
                    w[s]
                }
                Gate::Copy(x, s) => {
                    let s = s as usize;
                    row(s, wires[x as usize], wc);
                    w[s]
                }
            };
            wires.push(v);
        }
    }

    /// Add `(a A_0 + b B_0)^T u` into the output, by one backward walk; a composite walks its copies apart.
    ///
    /// # Panics
    ///
    /// - The vector or the output has the wrong length.
    pub(crate) fn add_fold_transpose<V: Field>(&self, a: V, b: V, u: &[V], m: &mut [V]) {
        assert_eq!(u.len(), 1 << self.k_log, "one weight per row");
        assert_eq!(m.len(), u.len(), "one output per slot");
        let c = self.const_pos;
        if self.parts.is_empty() {
            let mut adj = V::zero_vec(self.gates.len());
            let constant = self.walk(a, b, u, m, &mut adj, true);
            m[c] += constant;
            return;
        }
        // The copies share nothing but the constant, which reads its own row once.
        let mut constant = (a + b) * u[c];
        let (mut rest, mut offset) = (&mut *m, 0);
        for part in &self.parts {
            let kind = part.kind();
            let bits = 1 << (kind.k_log + part.log_copies());
            let (of, after) = rest.split_at_mut(bits);
            rest = after;
            constant += of
                .par_chunks_exact_mut(1 << kind.k_log)
                .zip(u[offset..][..bits].par_chunks_exact(1 << kind.k_log))
                .map_init(
                    || V::zero_vec(kind.gates.len()),
                    |adj, (m, u)| {
                        adj.fill(V::ZERO);
                        kind.walk(a, b, u, m, adj, false)
                    },
                )
                .reduce(|| V::ZERO, |x, y| x + y);
            offset += bits;
        }
        m[c] += constant;
    }

    /// The backward walk of a plain circuit over its own slots, returning what falls on the constant's slot.
    /// A copy inside a composite (`own` false) has no row of its own for the constant.
    pub(crate) fn walk<V: Field>(
        &self,
        a: V,
        b: V,
        u: &[V],
        m: &mut [V],
        adj: &mut [V],
        own: bool,
    ) -> V {
        let c = self.const_pos;
        let mut constant = V::ZERO;
        // Each wire's adjoint: the row weight its consumers handed back.
        for (i, &gate) in self.gates.iter().enumerate().rev() {
            let g = adj[i];
            match gate {
                Gate::Free(s) if s as usize == c => {
                    constant += g;
                    if own {
                        constant += (a + b) * u[c];
                    }
                }
                // A reads the slot, B the constant.
                Gate::Free(s) => {
                    let s = s as usize;
                    m[s] += g + a * u[s];
                    constant += b * u[s];
                }
                // An XOR passes its adjoint to both operands.
                Gate::Xor(x, y) => {
                    adj[x as usize] += g;
                    adj[y as usize] += g;
                }
                // A reads x, B reads y; the slot collects its consumers' adjoint.
                Gate::And(x, y, s) => {
                    let s = s as usize;
                    m[s] += g;
                    adj[x as usize] += a * u[s];
                    adj[y as usize] += b * u[s];
                }
                // A reads x, B the constant.
                Gate::Copy(x, s) => {
                    let s = s as usize;
                    m[s] += g;
                    adj[x as usize] += a * u[s];
                    constant += b * u[s];
                }
            }
        }
        constant
    }
}

/// Append gates at a fixed width: a kind byte, then three big-endian words.
fn encode_gates(gates: &[Gate], out: &mut Vec<u8>) {
    for &gate in gates {
        let (kind, words) = match gate {
            Gate::Free(s) => (0, [s, 0, 0]),
            Gate::Xor(x, y) => (1, [x, y, 0]),
            Gate::And(x, y, s) => (2, [x, y, s]),
            Gate::Copy(x, s) => (3, [x, s, 0]),
        };
        out.push(kind);
        for w in words {
            out.extend_from_slice(&w.to_be_bytes());
        }
    }
}
