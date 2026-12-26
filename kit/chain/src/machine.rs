//! Where a contract meets the machine that runs it: the four things a program may ask the chain for, the three it has to
//! have, and its memory. All of the kit's `unsafe` stands here; a contract needs none.

use crate::Call;
use alloc::alloc::{GlobalAlloc, Layout};
use alloc::boxed::Box;
use alloc::vec;
use core::arch::wasm32;
use core::panic::PanicInfo;
use core::ptr::{null_mut, slice_from_raw_parts_mut};
use core::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::Relaxed};

/// Makes a program of a function `fn(&Call) -> Option<()>`.
#[macro_export]
macro_rules! program {
    ($does:path) => {
        #[unsafe(no_mangle)]
        extern "C" fn place(long: usize) -> *mut u8 {
            $crate::machine::place(long)
        }

        #[unsafe(no_mangle)]
        extern "C" fn run(_: usize) -> u32 {
            $crate::machine::run($does)
        }
    };
}

#[link(wasm_import_module = "chain")]
unsafe extern "C" {
    fn get(key: *const u8, key_long: usize, to: *mut u8, most: usize) -> u32;
    fn set(key: *const u8, key_long: usize, from: *const u8, long: usize);
    fn ask(from: *const u8, long: usize);
    fn hash(from: *const u8, long: usize, to: *mut u8);
}

/// Reads what lies under a key into `to`, and gives how long it is.
pub(crate) fn read(key: &[u8], to: &mut [u8]) -> Option<usize> {
    // SAFETY: the machine reads the key where it lies, and writes to `to` no more than its length.
    let long = unsafe { get(key.as_ptr(), key.len(), to.as_mut_ptr(), to.len()) };
    (long != u32::MAX).then_some(long as usize)
}

pub(crate) fn keep(key: &[u8], value: &[u8]) {
    // SAFETY: the machine reads both where they lie.
    unsafe { set(key.as_ptr(), key.len(), value.as_ptr(), value.len()) }
}

pub(crate) fn request(what: &[u8]) {
    // SAFETY: the machine reads it where it lies.
    unsafe { ask(what.as_ptr(), what.len()) }
}

pub(crate) fn hash_of(what: &[u8]) -> [u8; 64] {
    let mut to = [0; 64];
    // SAFETY: the machine reads `what` where it lies, and writes 64 bytes.
    unsafe { hash(what.as_ptr(), what.len(), to.as_mut_ptr()) }
    to
}

/// The words of the call, where the machine put them, and how many.
static WORDS: (AtomicPtr<u8>, AtomicUsize) = (AtomicPtr::new(null_mut()), AtomicUsize::new(0));

/// Where the machine is to put so many bytes of words: the program's `place`.
#[must_use]
pub fn place(long: usize) -> *mut u8 {
    let at = Box::into_raw(vec![0; long].into_boxed_slice()).cast();
    WORDS.0.store(at, Relaxed);
    WORDS.1.store(long, Relaxed);
    at
}

/// Does the call whose words lie there, and gives 1 for yes: the program's `run`.
pub fn run(does: impl Fn(&Call) -> Option<()>) -> u32 {
    let (at, long) = (WORDS.0.swap(null_mut(), Relaxed), WORDS.1.load(Relaxed));
    if at.is_null() {
        return 0;
    }
    // SAFETY: it comes from a box of that length, and is taken once.
    let words = unsafe { Box::from_raw(slice_from_raw_parts_mut(at, long)) };
    u32::from(Call::decode(&words).and_then(|call| does(&call)).is_some())
}

/// Hands memory out from the front and takes none back: a call has its memory for itself, and it ends with the call.
struct Memory;

#[global_allocator]
static MEMORY: Memory = Memory;
/// The first byte not handed out.
static NEXT: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    static __heap_base: u8;
}

// SAFETY: what is handed out lies behind the program's own data, before the end of the memory, and is handed out once.
unsafe impl GlobalAlloc for Memory {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let next = NEXT.load(Relaxed).max((&raw const __heap_base).addr()).next_multiple_of(layout.align());
        let end = wasm32::memory_size(0) * 65_536;
        let Some(to) = next.checked_add(layout.size()).filter(|to| *to <= end) else { return null_mut() };
        NEXT.store(to, Relaxed);
        next as *mut u8
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[panic_handler]
fn no(_: &PanicInfo<'_>) -> ! {
    wasm32::unreachable()
}
