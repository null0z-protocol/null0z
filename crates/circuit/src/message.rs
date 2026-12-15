//! What passes inside a circuit's cells (`docs/network.md`, "Messages"): messages to a hop, and the streams a hop
//! opens for the client.
//!
//! A body, once a hop recognizes it, is its 32 zero bytes, the message's kind (its top bit set when the message goes
//! on in the next body), the stream it is about (0 for the circuit itself), the length of the part in this body, and
//! the part, then zeros. A message longer than a body goes in bodies one after another on the circuit, nothing
//! between them: a handshake's half is three or four, a stream's data one at a time.

use crate::layer::BODY;

/// Bytes of a message's part in one body.
pub const DATA: usize = BODY - HEAD;
/// Random bytes at the end of each `Data` body whose digest a Sendme is to carry: one who knows the bytes a stream
/// carries cannot then work the digest out ahead of the bodies and answer for them unseen (review finding N7, the
/// sniper attack Tor's proposal 289 is against). The body's part is that much shorter.
pub const NONCE: usize = 16;
/// The longest message: sixteen bodies.
pub const MOST: usize = 16 * DATA;
/// Bytes before the part: the zeros, the kind, the stream and the length.
const HEAD: usize = 32 + 1 + 4 + 2;
/// The kind's bit that says the message goes on.
const MORE: u8 = 0x80;

/// What a message asks or says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// To a hop: extend the circuit to the relay of this name (32 bytes), with the client's half of a handshake.
    Extend = 1,
    /// From a hop: the relay's half of that handshake.
    Extended,
    /// To the last hop: open a stream to what the data names.
    Begin,
    /// From it: the stream is open.
    Connected,
    /// A stream's bytes, either way.
    Data,
    /// The stream is over, either way.
    End,
    /// The window for more: so many bodies were taken off at the far end.
    Sendme,
    /// Nothing, for the hop it is sent to to drop: traffic that looks like any other.
    Drop,
    /// Between a client and its middle relay: one byte, the padding machine to run (`pad`), or 0 to stop; the
    /// relay's answer is the number it runs, or 0.
    Machine,
    /// To the last hop, a directory: keep this sealed descriptor: its work stamp (8 bytes), the ID of a recent block
    /// (64) it was stamped under, then the descriptor.
    Publish,
    /// From it: one byte, 0 if it kept the descriptor, else the bits of work it would take, or 255 if none would.
    Published,
    /// To a directory: the descriptor it keeps at this index (32 bytes) and place (one byte), the highest revision
    /// at place 0.
    Fetch,
    /// From it: that descriptor, or nothing.
    Found,
}

/// A message on a circuit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// What it is.
    pub kind: Kind,
    /// The stream it is about; 0 for the circuit itself.
    pub stream: u32,
    /// What it carries: at most `MOST` bytes.
    pub data: Vec<u8>,
}

/// The parts of a message gathered so far, from one hop.
#[derive(Default)]
pub struct Gather(Option<Message>);

/// A body that is no part of a message: the circuit must end.
#[derive(Debug, PartialEq, Eq)]
pub struct Broken;

impl Message {
    /// The bodies that carry the message, in order, each with its 32 zero bytes in front for its hop's layers.
    /// `None` if it carries more than `MOST` bytes.
    #[must_use]
    pub fn bodies(&self) -> Option<Vec<Box<[u8; BODY]>>> {
        let parts: Vec<&[u8]> = if self.data.is_empty() { vec![&[]] } else { self.data.chunks(DATA).collect() };
        (self.data.len() <= MOST).then(|| {
            let last = parts.len() - 1;
            parts.iter().enumerate().map(|(at, part)| self.body(part, at < last)).collect()
        })
    }

    /// One body: the head, then `part`, then zeros.
    fn body(&self, part: &[u8], more: bool) -> Box<[u8; BODY]> {
        let mut body = Box::new([0; BODY]);
        body[32] = self.kind as u8 | if more { MORE } else { 0 };
        body[33..37].copy_from_slice(&self.stream.to_le_bytes());
        body[37..39].copy_from_slice(&u16::try_from(part.len()).expect("a part fits a body").to_le_bytes());
        body[HEAD..HEAD + part.len()].copy_from_slice(part);
        body
    }
}

impl Gather {
    /// Takes the next body a hop recognized: the message, once its last part has come.
    ///
    /// # Errors
    /// If the body is not a message's part, or not the part that was to come next. It came from whoever holds the
    /// other end of the circuit, so this is never a panic.
    pub fn take(&mut self, body: &[u8; BODY]) -> Result<Option<Message>, Broken> {
        let more = body[32] & MORE != 0;
        #[rustfmt::skip]
        let kind = match body[32] & !MORE {
            1 => Kind::Extend,
            2 => Kind::Extended,
            3 => Kind::Begin,
            4 => Kind::Connected,
            5 => Kind::Data,
            6 => Kind::End,
            7 => Kind::Sendme,
            8 => Kind::Drop,
            9 => Kind::Machine,
            10 => Kind::Publish,
            11 => Kind::Published,
            12 => Kind::Fetch,
            13 => Kind::Found,
            _ => return Err(Broken),
        };
        let stream = u32::from_le_bytes([body[33], body[34], body[35], body[36]]);
        let len = usize::from(u16::from_le_bytes([body[37], body[38]]));
        let part = body.get(HEAD..HEAD + len).ok_or(Broken)?;
        let message = self.0.get_or_insert_with(|| Message { kind, stream, data: vec![] });
        if (message.kind, message.stream) != (kind, stream) || message.data.len() + len > MOST {
            return Err(Broken);
        }
        message.data.extend(part);
        Ok(if more { None } else { self.0.take() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ONION;

    #[test]
    fn a_message_goes_in_bodies_and_is_gathered_again() {
        let extend = Message { kind: Kind::Extend, stream: 0, data: vec![9; 32 + ONION] };
        let bodies = extend.bodies().unwrap();
        assert_eq!(bodies.len(), 4, "a name and a handshake's half");
        let mut gather = Gather::default();
        for body in &bodies[..3] {
            assert_eq!(gather.take(body), Ok(None));
        }
        assert_eq!(gather.take(&bodies[3]), Ok(Some(extend)));
        // An empty message is one body; data of `MOST` is sixteen; more is not sent.
        let end = Message { kind: Kind::End, stream: 4, data: vec![] };
        assert_eq!(Gather::default().take(&end.bodies().unwrap()[0]), Ok(Some(end)));
        assert_eq!(Message { kind: Kind::Data, stream: 1, data: vec![1; MOST] }.bodies().unwrap().len(), 16);
        assert!(Message { kind: Kind::Data, stream: 1, data: vec![1; MOST + 1] }.bodies().is_none());
    }

    #[test]
    fn a_body_that_is_no_part_of_the_message_ends_the_circuit() {
        let long = Message { kind: Kind::Data, stream: 2, data: vec![5; DATA + 1] }.bodies().unwrap();
        let other = Message { kind: Kind::Data, stream: 3, data: vec![5; 3] }.bodies().unwrap();
        let mut gather = Gather::default();
        assert_eq!(gather.take(&long[0]), Ok(None));
        assert_eq!(gather.take(&other[0]), Err(Broken), "another stream's part in the middle");
        let mut bent = long[1].clone();
        bent[32] = 0x7f;
        assert_eq!(Gather::default().take(&bent), Err(Broken), "a kind there is none of");
        bent[32] = Kind::Data as u8;
        bent[37..39].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(Gather::default().take(&bent), Err(Broken), "a length past the body");
        // Seventeen parts: past the longest message.
        let mut gather = Gather::default();
        let part = Message { kind: Kind::Data, stream: 1, data: vec![1; 2 * DATA] }.bodies().unwrap()[0].clone();
        let taken: Vec<_> = (0..17).map(|_| gather.take(&part)).collect();
        assert!(taken[..16].iter().all(|taken| *taken == Ok(None)) && taken[16] == Err(Broken));
    }
}
