//! The encrypted link two nodes talk over: ML-KEM-1024, then AES-256-GCM (spec: "Network").
//!
//! The side that connects sends a fresh ML-KEM key; the other side seals a secret to it and sends that back. Both
//! hash the secret with the key and the sealed secret into two AES keys, one for each direction. Every message
//! then goes as its sealed length in four bytes and the message sealed under the next nonce, a counter, so one
//! that is changed, dropped, repeated, moved or sent back to its sender does not open, and the link is over.
//!
//! Neither side proves who it is here, so this alone stops someone listening, not someone in the middle. A link
//! has a name, the hash of what was sent to open it, which differs on the two sides of one in the middle: an
//! end that signs it shows the other who it is (`Seal::name`; a hub and those it pays do). Not here yet: nodes
//! pinning the ML-DSA-87 identities of peers they choose, and padding, without which the lengths show.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce};
use hash::{Digest, Tag, hash};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PublicKey};
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use zeroize::Zeroizing;

/// The most bytes in one message: a block with its proofs, and the byte that says it is one.
pub const MOST: usize = tx::BLOCK + tx::PROOFS + 1;
/// Bytes of an ML-KEM-1024 key, and of a secret sealed to one.
const KEM: usize = 1568;
/// Bytes sealing adds to a message.
const SEAL: usize = 16;

/// The sending half of a link.
pub struct Seal(Half, Digest);

/// The receiving half of a link.
pub struct Open(Half);

/// One direction's key and how many messages have used it.
struct Half {
    cipher: Aes256Gcm,
    count: u64,
}

/// Opens a link as the side that connected. `randomness` must be fresh and secret.
///
/// # Errors
/// If the stream fails.
pub fn connect(stream: &mut (impl Read + Write), randomness: [u8; 64]) -> io::Result<(Seal, Open)> {
    let pair = mlkem1024::generate_key_pair(randomness);
    stream.write_all(pair.public_key().as_slice())?;
    stream.flush()?;
    let mut sealed = [0; KEM];
    stream.read_exact(&mut sealed)?;
    let secret = Zeroizing::new(mlkem1024::decapsulate(pair.private_key(), &MlKem1024Ciphertext::from(sealed)));
    let (ours, theirs) = halves(&secret, pair.public_key().as_slice(), &sealed);
    Ok((Seal(ours, hash(Tag::Name, &[pair.public_key().as_slice(), &sealed])), Open(theirs)))
}

/// Opens a link as the side that was connected to. `randomness` must be fresh and secret.
///
/// # Errors
/// If the stream fails or the key sent is not an ML-KEM key.
pub fn accept(stream: &mut (impl Read + Write), randomness: [u8; 32]) -> io::Result<(Seal, Open)> {
    let mut key = [0; KEM];
    stream.read_exact(&mut key)?;
    let public = MlKem1024PublicKey::from(key);
    if !mlkem1024::validate_public_key(&public) {
        return Err(ErrorKind::InvalidData.into());
    }
    let (sealed, secret) = mlkem1024::encapsulate(&public, randomness);
    let secret = Zeroizing::new(secret);
    stream.write_all(sealed.as_slice())?;
    stream.flush()?;
    let (theirs, ours) = halves(&secret, &key, sealed.as_slice());
    Ok((Seal(ours, hash(Tag::Name, &[&key, sealed.as_slice()])), Open(theirs)))
}

impl Seal {
    /// The link's name: the same at both ends, and at no other link, one in the middle's two included. Nothing
    /// in it is secret.
    #[must_use]
    pub fn name(&self) -> &Digest {
        &self.1
    }

    /// Sends `message`.
    ///
    /// # Errors
    /// If the message is longer than `MOST` or the stream fails.
    pub fn send(&mut self, to: &mut impl Write, message: &[u8]) -> io::Result<()> {
        if message.len() > MOST {
            return Err(ErrorKind::InvalidInput.into());
        }
        let nonce = self.0.nonce();
        let sealed = self.0.cipher.encrypt(&nonce, message).map_err(|_| ErrorKind::InvalidInput)?;
        let len = u32::try_from(sealed.len()).map_err(|_| ErrorKind::InvalidInput)?;
        to.write_all(&len.to_le_bytes())?;
        to.write_all(&sealed)?;
        to.flush()
    }
}

impl Open {
    /// Waits for the next message. After any error the link is over: nothing later will open.
    ///
    /// # Errors
    /// If the stream fails or ends, the length is over the limit, or the message does not open.
    pub fn receive(&mut self, from: &mut impl Read) -> io::Result<Vec<u8>> {
        let mut len = [0; 4];
        from.read_exact(&mut len)?;
        let len = u64::from(u32::from_le_bytes(len));
        if len > (MOST + SEAL) as u64 {
            return Err(ErrorKind::InvalidData.into());
        }
        // Read as it comes, so a length alone makes this node set aside no memory.
        let mut sealed = vec![];
        if from.take(len).read_to_end(&mut sealed)? as u64 != len {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        let nonce = self.0.nonce();
        self.0.cipher.decrypt(&nonce, &sealed[..]).map_err(|_| ErrorKind::InvalidData.into())
    }
}

impl Half {
    /// The nonce for the next message: the count of those before it, never used twice under one key.
    fn nonce(&mut self) -> Nonce<Aes256Gcm> {
        let nonce = [&[0; 4][..], &self.count.to_le_bytes()].concat();
        self.count += 1;
        Nonce::<Aes256Gcm>::try_from(&nonce[..]).expect("12 bytes is a GCM nonce")
    }
}

/// The two directions' keys, the connecting side's sending key first.
fn halves(secret: &[u8; 32], key: &[u8], sealed: &[u8]) -> (Half, Half) {
    let keys = Zeroizing::new(hash(Tag::Link, &[secret, key, sealed]));
    let half = |key: &[u8]| {
        let cipher = Aes256Gcm::new_from_slice(key).expect("32 bytes is an AES-256 key");
        Half { cipher, count: 0 }
    };
    (half(&keys[..32]), half(&keys[32..]))
}

/// How long a proxy has to answer: Tor builds a circuit first, which takes seconds and sometimes a minute.
const PROXIED: Duration = Duration::from_secs(120);

/// A connection to `to`, a name or number and a port (`abc.onion:18444`), made by the SOCKS5 proxy at `proxy`
/// (spec: "Network"): Tor's is at `127.0.0.1:9050`. The name goes to the proxy as it is, so nothing is looked up
/// here and the far side sees the proxy's address, not this machine's. The stream is left with a read timeout.
///
/// # Errors
/// If the proxy is not there, is not one, or does not reach `to`.
pub fn proxied(proxy: &str, to: &str) -> io::Result<TcpStream> {
    let (host, port) = to.rsplit_once(':').ok_or(ErrorKind::InvalidInput)?;
    let (host, port) = (host.trim_matches(['[', ']']), port.parse::<u16>().map_err(|_| ErrorKind::InvalidInput)?);
    let len = u8::try_from(host.len()).ok().filter(|len| *len > 0).ok_or(ErrorKind::InvalidInput)?;
    let mut stream = TcpStream::connect(proxy)?;
    stream.set_read_timeout(Some(PROXIED))?;
    // Version 5, and one way to sign in, which is not to.
    let mut agreed = [0; 2];
    stream.write_all(&[5, 1, 0])?;
    stream.read_exact(&mut agreed)?;
    // Connect to the name that follows.
    let mut answer = [0; 5];
    stream.write_all(&[&[5, 1, 0, 3, len][..], host.as_bytes(), &port.to_be_bytes()].concat())?;
    stream.read_exact(&mut answer)?;
    let ([5, 0], [5, 0, _, kind, first]) = (agreed, answer) else { return Err(ErrorKind::ConnectionRefused.into()) };
    // The address the proxy connected from follows, and its port: read past them.
    let rest = match kind {
        1 => 3,
        4 => 15,
        3 => usize::from(first),
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    stream.read_exact(&mut vec![0; rest + 2])?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// One end of a stream: what it will read, and what it has written.
    struct End(Cursor<Vec<u8>>, Vec<u8>);

    impl Read for End {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.0.read(b)
        }
    }

    impl Write for End {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.1.write(b)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Both sides of a new link: the connecting side's halves, then the other's.
    fn link() -> ((Seal, Open), (Seal, Open)) {
        let key = mlkem1024::generate_key_pair([1; 64]).public_key().as_slice().to_vec();
        let mut accepting = End(Cursor::new(key.clone()), vec![]);
        let theirs = accept(&mut accepting, [2; 32]).unwrap();
        let mut connecting = End(Cursor::new(accepting.1), vec![]);
        let ours = connect(&mut connecting, [1; 64]).unwrap();
        assert_eq!(connecting.1, key);
        (ours, theirs)
    }

    fn sealed(seal: &mut Seal, message: &[u8]) -> Vec<u8> {
        let mut wire = vec![];
        seal.send(&mut wire, message).unwrap();
        wire
    }

    fn opened(open: &mut Open, wire: &[u8]) -> Result<Vec<u8>, ErrorKind> {
        open.receive(&mut &wire[..]).map_err(|e| e.kind())
    }

    #[test]
    fn messages_cross_both_ways_and_look_like_nothing_on_the_wire() {
        let ((mut seal, mut open), (mut their_seal, mut their_open)) = link();
        assert_eq!(seal.name(), their_seal.name(), "one name at both ends");
        let wire = [sealed(&mut seal, b"first"), sealed(&mut seal, b""), sealed(&mut seal, b"first")].concat();
        assert!(!wire.windows(5).any(|bytes| bytes == b"first"));
        assert_ne!(wire[..4 + 5 + SEAL], wire[2 * 4 + 5 + 2 * SEAL..], "the same message twice is sealed differently");
        let from = &mut &wire[..];
        for message in [&b"first"[..], b"", b"first"] {
            assert_eq!(their_open.receive(from).unwrap(), message);
        }
        assert_eq!(opened(&mut open, &sealed(&mut their_seal, b"back")).unwrap(), b"back");
    }

    #[test]
    fn a_message_changed_repeated_moved_or_sent_back_does_not_open() {
        let ((mut seal, mut open), (_, mut their_open)) = link();
        let (first, second) = (sealed(&mut seal, b"first"), sealed(&mut seal, b"second"));
        assert_eq!(opened(&mut open, &first), Err(ErrorKind::InvalidData), "sent back to its sender");
        assert_eq!(opened(&mut their_open, &second), Err(ErrorKind::InvalidData), "the first was dropped");

        let ((mut seal, _), (_, mut their_open)) = link();
        let first = sealed(&mut seal, b"first");
        assert_eq!(opened(&mut their_open, &first).unwrap(), b"first");
        assert_eq!(opened(&mut their_open, &first), Err(ErrorKind::InvalidData), "repeated");

        for bit in [32, 8 * first.len() - 1] {
            let ((mut seal, _), (_, mut their_open)) = link();
            let mut changed = sealed(&mut seal, b"first");
            changed[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(opened(&mut their_open, &changed), Err(ErrorKind::InvalidData));
        }
    }

    #[test]
    fn a_length_over_the_limit_a_cut_message_and_a_key_that_is_not_one_are_refused() {
        let ((mut seal, _), (_, mut their_open)) = link();
        let over = u32::try_from(MOST + SEAL + 1).unwrap().to_le_bytes();
        assert_eq!(opened(&mut their_open, &over), Err(ErrorKind::InvalidData));
        let whole = sealed(&mut seal, b"first");
        assert_eq!(opened(&mut their_open, &whole[..whole.len() - 1]), Err(ErrorKind::UnexpectedEof));
        assert_eq!(seal.send(&mut vec![], &vec![0; MOST + 1]).map_err(|e| e.kind()), Err(ErrorKind::InvalidInput));

        let mut stream = End(Cursor::new(vec![0xff; KEM]), vec![]);
        assert_eq!(accept(&mut stream, [2; 32]).err().map(|e| e.kind()), Some(ErrorKind::InvalidData));
        assert!(stream.1.is_empty(), "nothing is sent back");
    }
}
