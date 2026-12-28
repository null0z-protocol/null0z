//! The encrypted link two nodes talk over: ML-KEM-1024, then AES-256-GCM (spec: "Network").
//!
//! The side that connects sends a fresh ML-KEM key; the other side seals a secret to it and sends that back. Both
//! hash the secret with the key and the sealed secret into two AES keys, one for each direction. Every message
//! then goes as its sealed length in four bytes and the message sealed under the next nonce, a counter, with those
//! four bytes as associated data (protocol 15), so one that is changed, its length's marks included, dropped,
//! repeated, moved or sent back to its sender does not open, and the link is over.
//!
//! Neither side proves who it is here, so this alone stops someone listening, not someone in the middle. A link
//! has a name, the hash of what was sent to open it, which differs on the two sides of one in the middle: an
//! end that signs it shows the other who it is (`Seal::name`).
//!
//! Padding (2026-12-11, protocol 3): once a sender knows the other end reads it ([`Seal::pad`]), each message is
//! sealed with its length in front and zeros after, to a size of 512 bytes times a power of two up to 1 MiB and a
//! whole number of MiB above, so that the lengths a watcher sees say little more than small, a transaction or a
//! block. A padded message's length has its top bit set, which no unpadded one can have; every end reads both.
//!
//! A new key each way (2026-12-12, protocol 6): a sender that knows the other end reads it ([`Seal::steps`])
//! takes the next key every `STEP` messages or `STEP_BYTES` bytes, the hash of the one before, and marks the
//! first message under it by the length's second bit. The key before is forgotten, so what is read from a node's
//! memory later opens only what was sent since the last step.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, AeadInOut, KeyInit, Nonce, Payload};
use hash::{Digest, Tag, hash};
use libcrux_ml_kem::mlkem1024::{self, MlKem1024Ciphertext, MlKem1024PublicKey};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// The most bytes in one message: a block with its proofs, and the byte that says it is one.
pub const MOST: usize = tx::BLOCK + tx::PROOFS + 1;
/// Bytes of an ML-KEM-1024 key, and of a secret sealed to one.
const KEM: usize = 1568;
/// Bytes sealing adds to a message.
const SEAL: usize = 16;
/// The bit of a sealed length that says the message is padded.
const PADDED: u32 = 1 << 31;
/// The bit of a sealed length that says the message is the first under the next key.
const STEPPED: u32 = 1 << 30;
/// Messages, and bytes, a key seals before a sender that steps takes the next. Provisional.
const STEP: u64 = 1 << 16;
const STEP_BYTES: u64 = 1 << 30;
/// The smallest padded message.
const CELL: usize = 512;
/// The size from which padding goes by whole MiB.
const LARGE: usize = 1 << 20;

/// The sending half of a link, its name, whether it pads and whether it steps to new keys.
pub struct Seal(Half, Digest, bool, bool);

/// The receiving half of a link.
pub struct Open(Half);

/// One direction's key, and how many messages and bytes it has sealed.
struct Half {
    key: Zeroizing<[u8; 32]>,
    cipher: Aes256Gcm,
    count: u64,
    bytes: u64,
}

/// Opens a link as the side that connected. `randomness` must be fresh and secret.
///
/// # Errors
/// If the stream fails.
pub fn connect(stream: &mut (impl Read + Write), randomness: [u8; 64]) -> io::Result<(Seal, Open)> {
    // The seed and the private key are wiped on every way out: read later from memory, either opens a recorded
    // link from its start.
    let randomness = Zeroizing::new(randomness);
    let (private, public) = mlkem1024::generate_key_pair(*randomness).into_parts();
    let private = Wiped(private);
    stream.write_all(public.as_slice())?;
    stream.flush()?;
    let mut sealed = [0; KEM];
    stream.read_exact(&mut sealed)?;
    let secret = Zeroizing::new(mlkem1024::decapsulate(&private.0, &MlKem1024Ciphertext::from(sealed)));
    let (ours, theirs) = halves(&secret, public.as_slice(), &sealed);
    Ok((Seal(ours, hash(Tag::Name, &[public.as_slice(), &sealed]), false, false), Open(theirs)))
}

/// An ML-KEM private key wiped when dropped: the library's type is not.
struct Wiped(mlkem1024::MlKem1024PrivateKey);

impl Drop for Wiped {
    // Not inlined: here the key's own bytes are overwritten through the reference, which a caller that knows the
    // key is about to go would leave out, wiping only the copy.
    #[inline(never)]
    fn drop(&mut self) {
        let mut bytes: [u8; PRIVATE] = std::mem::take(&mut self.0).into();
        bytes.zeroize();
    }
}

/// The bytes of an ML-KEM-1024 private key.
const PRIVATE: usize = 3168;

/// Opens a link as the side that was connected to. `randomness` must be fresh and secret.
///
/// # Errors
/// If the stream fails or the key sent is not an ML-KEM key.
pub fn accept(stream: &mut (impl Read + Write), randomness: [u8; 32]) -> io::Result<(Seal, Open)> {
    let randomness = Zeroizing::new(randomness);
    let mut key = [0; KEM];
    stream.read_exact(&mut key)?;
    let public = MlKem1024PublicKey::from(key);
    if !mlkem1024::validate_public_key(&public) {
        return Err(ErrorKind::InvalidData.into());
    }
    let (sealed, secret) = mlkem1024::encapsulate(&public, *randomness);
    let secret = Zeroizing::new(secret);
    stream.write_all(sealed.as_slice())?;
    stream.flush()?;
    let (theirs, ours) = halves(&secret, &key, sealed.as_slice());
    Ok((Seal(ours, hash(Tag::Name, &[&key, sealed.as_slice()]), false, false), Open(theirs)))
}

impl Seal {
    /// The link's name: the same at both ends, and at no other link, one in the middle's two included. Nothing
    /// in it is secret.
    #[must_use]
    pub fn name(&self) -> &Digest {
        &self.1
    }

    /// Pads every message from here on: for an end known to read padded messages.
    pub fn pad(&mut self) {
        self.2 = true;
    }

    /// Takes a new key each `STEP` messages or `STEP_BYTES` bytes from here on: for an end known to read them.
    pub fn steps(&mut self) {
        self.3 = true;
    }

    /// Whether this end pads.
    #[must_use]
    pub fn padded(&self) -> bool {
        self.2
    }

    /// Sends `message`.
    ///
    /// # Errors
    /// If the message is longer than `MOST` or the stream fails.
    pub fn send(&mut self, to: &mut impl Write, message: &[u8]) -> io::Result<()> {
        if message.len() > MOST {
            return Err(ErrorKind::InvalidInput.into());
        }
        let stepped = self.3 && (self.0.count >= STEP || self.0.bytes >= STEP_BYTES);
        if stepped {
            self.0.step();
        }
        let nonce = self.0.nonce();
        let padded = self.2.then(|| {
            let mut padded = Zeroizing::new(u32::try_from(message.len()).unwrap_or(0).to_le_bytes().to_vec());
            padded.extend(message);
            let len = size(padded.len());
            padded.resize(len, 0);
            padded
        });
        let msg = padded.as_deref().map_or(message, |padded| &padded[..]);
        let len = u32::try_from(msg.len() + SEAL).map_err(|_| ErrorKind::InvalidInput)?;
        let marks = if self.2 { PADDED } else { 0 } | if stepped { STEPPED } else { 0 };
        let aad = (len | marks).to_le_bytes();
        let sealed = self.0.cipher.encrypt(&nonce, Payload { msg, aad: &aad }).map_err(|_| ErrorKind::InvalidInput)?;
        self.0.bytes += sealed.len() as u64;
        // In one write: on a TCP stream with no `nodelay`, the second of two waits a round trip for the first's
        // acknowledgement, once for every question a wallet asks.
        to.write_all(&[&aad[..], &sealed].concat())?;
        to.flush()
    }
}

impl Open {
    /// Waits for the next message. After any error the link is over: nothing later will open.
    ///
    /// # Errors
    /// If the stream fails or ends, the length is over the limit, or the message does not open.
    pub fn receive(&mut self, from: &mut impl Read) -> io::Result<Vec<u8>> {
        self.receive_within(from, MOST)
    }

    /// The same from an end that has no message longer than `most` bytes to send: a longer one ends the link at its
    /// length, before any of it is read.
    ///
    /// # Errors
    /// As [`Open::receive`], with `most` for the limit.
    pub fn receive_within(&mut self, from: &mut impl Read, most: usize) -> io::Result<Vec<u8>> {
        let mut aad = [0; 4];
        from.read_exact(&mut aad)?;
        let len = u32::from_le_bytes(aad);
        let (padded, stepped, len) = (len & PADDED != 0, len & STEPPED != 0, len & !(PADDED | STEPPED));
        let len = u64::from(len);
        if len > (if padded { size(most + 4) } else { most } + SEAL) as u64 {
            return Err(ErrorKind::InvalidData.into());
        }
        // Read as it comes, so a length alone makes this node set aside no memory.
        let mut sealed = vec![];
        if from.take(len).read_to_end(&mut sealed)? as u64 != len {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        if stepped {
            self.0.step();
        }
        // Opened where it was read, and its padding cut off there: a message up to `MOST` is held once, not three
        // times (a padded one of `MOST` measured 70 MB at its peak, 179 MB before).
        let nonce = self.0.nonce();
        AeadInOut::decrypt_in_place(&self.0.cipher, &nonce, &aad, &mut sealed).map_err(|_| ErrorKind::InvalidData)?;
        // What is given out holds no more than its length: who counts what waits counts that.
        if !padded {
            sealed.shrink_to_fit();
            return Ok(sealed);
        }
        let inner = sealed.first_chunk::<4>().map(|inner| u32::from_le_bytes(*inner)).ok_or(ErrorKind::InvalidData)?;
        let inner =
            usize::try_from(inner).ok().filter(|inner| inner + 4 <= sealed.len()).ok_or(ErrorKind::InvalidData)?;
        sealed.drain(..4);
        sealed.truncate(inner);
        sealed.shrink_to_fit();
        Ok(sealed)
    }
}

/// The size a message of `len` bytes, its length in front, is padded to.
fn size(len: usize) -> usize {
    if len <= LARGE { len.max(CELL).next_power_of_two() } else { len.div_ceil(LARGE) * LARGE }
}

impl Half {
    fn new(key: &[u8]) -> Self {
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(key.try_into().expect("32 bytes is an AES-256 key"));
        let cipher = Aes256Gcm::new_from_slice(&*key).expect("32 bytes is an AES-256 key");
        Half { key, cipher, count: 0, bytes: 0 }
    }

    /// The next key, the hash of this one, which is forgotten; its count starts again.
    fn step(&mut self) {
        *self = Half::new(&Zeroizing::new(hash(Tag::Link, &[&*self.key, b"step"]))[..32]);
    }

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
    (Half::new(&keys[..32]), Half::new(&keys[32..]))
}

/// How long a proxy has to answer: Tor builds a circuit first, which takes seconds and sometimes a minute.
const PROXIED: Duration = Duration::from_secs(120);

/// A connection to `at`, made within `wait`, that any handle to it ends. On Windows one made by `try_clone` just after
/// `connect_timeout` may take the stream for one not connected, for good: its `shutdown` fails and the stream stays
/// open. So the stream is given out once a new handle knows better, within a millisecond or two.
///
/// # Errors
/// If `at` does not take the connection within `wait`, or it ends at once.
pub fn reached(at: &SocketAddr, wait: Duration) -> io::Result<TcpStream> {
    let (stream, start) = (TcpStream::connect_timeout(at, wait)?, Instant::now());
    while stream.try_clone()?.peer_addr().is_err() {
        stream.peer_addr()?;
        if start.elapsed() > wait {
            return Err(ErrorKind::TimedOut.into());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(stream)
}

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

    #[test]
    fn a_stream_just_reached_is_ended_by_any_handle_to_it() {
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                    let at = listener.local_addr().unwrap();
                    for _ in 0..100 {
                        let stream = reached(&at, Duration::from_secs(5)).unwrap();
                        let handle = stream.try_clone().unwrap();
                        let (mut far, _) = listener.accept().unwrap();
                        handle.shutdown(std::net::Shutdown::Both).unwrap();
                        far.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                        assert_eq!(far.read(&mut [0]).unwrap(), 0, "the other end sees it");
                    }
                });
            }
        });
    }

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

    #[test]
    fn a_message_goes_in_one_write() {
        struct Writes(usize);
        impl Write for Writes {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                Ok(b.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let ((mut seal, _), _) = link();
        for padded in [false, true] {
            if padded {
                seal.pad();
            }
            let mut to = Writes(0);
            seal.send(&mut to, &[7; 3_000]).unwrap();
            assert_eq!(to.0, 1, "a length written alone holds the rest back a round trip");
        }
    }

    fn opened(open: &mut Open, wire: &[u8]) -> Result<Vec<u8>, ErrorKind> {
        open.receive(&mut &wire[..]).map_err(|e| e.kind())
    }

    #[test]
    fn a_sender_that_steps_takes_a_new_key_and_the_old_one_no_longer_opens() {
        let ((mut seal, _), (_, mut their_open)) = link();
        seal.steps();
        let mut before = None;
        for n in 0..=STEP {
            let wire = sealed(&mut seal, b"m");
            if n == STEP - 1 {
                before = Some(their_open.0.key.clone());
            }
            assert_eq!(wire[3] & 0x40 != 0, n == STEP, "the first message under the next key is marked");
            assert_eq!(opened(&mut their_open, &wire).unwrap(), b"m");
        }
        assert!(before.is_some_and(|before| *before != *their_open.0.key), "the key moved on");
        // A message marked with no step taken, or a step not marked, does not open.
        let (mut wire, next) = (sealed(&mut seal, b"m"), sealed(&mut seal, b"m"));
        wire[3] |= 0x40;
        assert!(opened(&mut their_open, &wire).is_err());
        let ((mut seal, _), (_, mut their_open)) = link();
        seal.steps();
        seal.0.count = STEP;
        let mut wire = sealed(&mut seal, b"m");
        wire[3] &= !0x40;
        assert!(opened(&mut their_open, &wire).is_err() && next.len() == wire.len());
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
    fn a_padded_message_shows_only_its_size_class_and_reads_back_beside_unpadded_ones() {
        let ((mut seal, _), (_, mut their_open)) = link();
        let plain = sealed(&mut seal, b"before");
        seal.pad();
        let small = [sealed(&mut seal, b""), sealed(&mut seal, &[7; 500])];
        let (middle, large) = (sealed(&mut seal, &vec![8; 70_000]), sealed(&mut seal, &vec![9; (1 << 20) + 1]));
        let lens: Vec<usize> =
            [&small[0], &small[1], &middle, &large].iter().map(|wire| wire.len() - 4 - SEAL).collect();
        assert_eq!(lens, [512, 512, 131_072, 2 << 20]);
        assert_eq!(small[0][3] & 0x80, 0x80, "the top bit of the length marks it");
        let wire = [plain, small.concat(), middle, large].concat();
        let from = &mut &wire[..];
        assert_eq!(their_open.receive(from).unwrap(), b"before");
        assert_eq!(their_open.receive(from).unwrap(), b"");
        assert_eq!(their_open.receive(from).unwrap(), [7; 500]);
        assert_eq!(their_open.receive(from).unwrap(), vec![8; 70_000]);
        assert_eq!(their_open.receive(from).unwrap(), vec![9; (1 << 20) + 1]);
        assert_eq!(size(MOST + 4) % (1 << 20), 0);
    }

    #[test]
    fn a_message_longer_than_its_reader_takes_is_refused_at_its_length() {
        let most = LARGE - 4;
        for pads in [false, true] {
            let ((mut seal, _), (_, mut their_open)) = link();
            seal.2 = pads;
            let (longest, longer) = (sealed(&mut seal, &vec![7; most]), sealed(&mut seal, &vec![7; most + 1]));
            assert_eq!(their_open.receive_within(&mut &longest[..], most).unwrap().len(), most);
            let mut left = &longer[..];
            let refused = their_open.receive_within(&mut left, most).unwrap_err();
            assert_eq!((refused.kind(), left.len()), (ErrorKind::InvalidData, longer.len() - 4), "none of it was read");
        }
    }

    /// A sender may pad as far as it likes: what is read of it is held without.
    #[test]
    fn a_message_read_holds_no_more_room_than_its_length() {
        let ((mut seal, _), (_, mut their_open)) = link();
        let mut held = vec![];
        for _ in 0..64 {
            let msg = [&1u32.to_le_bytes()[..], &vec![7; LARGE - 4]].concat();
            let aad = (u32::try_from(LARGE + SEAL).unwrap() | PADDED).to_le_bytes();
            let nonce = seal.0.nonce();
            let padded = seal.0.cipher.encrypt(&nonce, Payload { msg: &msg, aad: &aad }).unwrap();
            held.push(opened(&mut their_open, &[&aad[..], &padded].concat()).unwrap());
        }
        assert!(held.iter().all(|message| *message == [7]));
        let room: usize = held.iter().map(Vec::capacity).sum();
        assert!(room <= 64 * 64, "{room} bytes for 64");
        for pads in [false, true] {
            seal.2 = pads;
            let wire = sealed(&mut seal, &vec![7; LARGE - 4]);
            let message = opened(&mut their_open, &wire).unwrap();
            assert!(message.len() == LARGE - 4 && message.capacity() <= LARGE);
        }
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
        // The padded mark is under the tag: taken off, the padding would read as the message.
        let ((mut seal, _), (_, mut their_open)) = link();
        seal.pad();
        let mut changed = sealed(&mut seal, b"first");
        changed[3] ^= 0x80;
        assert_eq!(opened(&mut their_open, &changed), Err(ErrorKind::InvalidData));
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
