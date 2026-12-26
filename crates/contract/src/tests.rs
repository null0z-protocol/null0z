use super::*;

mod examples;
mod kit;

/// Code as a test writes it: each piece is an instruction with what it carries.
fn code(pieces: &[Vec<u8>]) -> Vec<u8> {
    [vec![KIND], pieces.concat()].concat()
}

fn number(n: u64) -> Vec<u8> {
    [&[op::NUMBER][..], &n.to_le_bytes()].concat()
}

fn bytes(b: &[u8]) -> Vec<u8> {
    [&[op::BYTES][..], &u16::try_from(b.len()).unwrap().to_le_bytes(), b].concat()
}

fn skip(op: u8, far: u16) -> Vec<u8> {
    [&[op][..], &far.to_le_bytes()].concat()
}

fn coin(owner: u8, value: u64) -> Coin {
    Coin { t_addr: [owner; 48], value, carries: None, from: None }
}

/// Whether the code says yes to a call that spends one coin and makes two, with these arguments.
fn yes_with(pieces: &[Vec<u8>], args: &[Vec<u8>]) -> bool {
    let (spent, made) = ([coin(1, 50)], [coin(2, 30), coin(1, 19)]);
    let call = Call {
        contract: &[8; 48],
        args,
        tx: &[9; 64],
        first: 7,
        height: 9,
        spent: &spent,
        made: &made,
        block: &|_| None,
    };
    allows(&code(pieces), &call)
}

fn yes(pieces: &[Vec<u8>]) -> bool {
    yes_with(pieces, &[])
}

/// Whether the two numbers under `op` leave `left`.
fn gives(a: u64, b: u64, op: u8, left: u64) -> bool {
    yes(&[number(a), number(b), vec![op], number(left), vec![op::SAME, op::MUST]])
}

#[test]
fn numbers_are_counted_and_an_overflow_refuses() {
    assert!(gives(2, 3, op::ADD, 5) && gives(7, 3, op::SUB, 4) && gives(6, 7, op::MUL, 42));
    assert!(
        gives(17, 5, op::DIV, 3) && gives(17, 5, op::REM, 2) && gives(2, 3, op::LESS, 1) && gives(3, 3, op::LESS, 0)
    );
    assert!(!gives(2, 3, op::ADD, 6), "the test tells a wrong sum");
    for (a, b, op) in
        [(u64::MAX, 1, op::ADD), (2, 3, op::SUB), (1 << 32, 1 << 32, op::MUL), (1, 0, op::DIV), (1, 0, op::REM)]
    {
        assert!(!yes(&[number(a), number(b), vec![op, op::DROP]]), "{op} of {a} and {b}");
    }
}

#[test]
fn a_truth_is_0_or_1_and_must_refuses_what_is_false() {
    assert!(yes(&[number(1), vec![op::MUST]]) && !yes(&[number(0), vec![op::MUST]]));
    assert!(!yes(&[number(2), vec![op::MUST]]) && !yes(&[bytes(&[1]), vec![op::MUST]]), "no truth");
    assert!(yes(&[number(0), vec![op::NOT, op::MUST]]) && !yes(&[number(2), vec![op::NOT, op::DROP]]));
    assert!(
        yes(&[number(1), number(1), vec![op::BOTH, op::MUST]])
            && !yes(&[number(1), number(0), vec![op::BOTH, op::MUST]])
    );
    assert!(
        yes(&[number(0), number(1), vec![op::EITHER, op::MUST]])
            && !yes(&[number(0), number(0), vec![op::EITHER, op::MUST]])
    );
    assert!(
        yes(&[bytes(b"ab"), bytes(b"ab"), vec![op::SAME, op::MUST]])
            && !yes(&[bytes(b"ab"), bytes(b"ac"), vec![op::SAME, op::MUST]])
    );
    assert!(!yes(&[bytes(&1u64.to_le_bytes()), number(1), vec![op::SAME, op::DROP]]), "a number is no byte string");
}

#[test]
fn byte_strings_are_joined_and_cut_within_their_length() {
    let whole = [bytes(b"ab"), bytes(b"cde"), vec![op::JOIN]];
    assert!(yes(&[&whole[..], &[bytes(b"abcde"), vec![op::SAME, op::MUST]]].concat()));
    assert!(yes(&[&whole[..], &[vec![op::LENGTH], number(5), vec![op::SAME, op::MUST]]].concat()));
    let part = |from, long| [&whole[..], &[number(from), number(long), vec![op::PART]]].concat();
    assert!(yes(&[&part(1, 3)[..], &[bytes(b"bcd"), vec![op::SAME, op::MUST]]].concat()));
    assert!(
        yes(&[&part(5, 0)[..], &[vec![op::DROP]]].concat()) && !yes(&[&part(3, 3)[..], &[vec![op::DROP]]].concat())
    );
    assert!(!yes(&[&part(1, u64::MAX)[..], &[vec![op::DROP]]].concat()), "a length that overflows");
    assert!(yes(&[number(77), vec![op::AS_BYTES, op::AS_NUMBER], number(77), vec![op::SAME, op::MUST]]));
    assert!(!yes(&[bytes(&[0; 7]), vec![op::AS_NUMBER, op::DROP]]), "8 bytes are a number, no fewer");
    let hashed = hash(Tag::Contract, &[b"x"]);
    assert!(yes(&[bytes(b"x"), vec![op::HASH], bytes(&hashed), vec![op::SAME, op::MUST]]));
}

#[test]
fn the_stack_is_moved_and_holds_no_more_than_its_bounds() {
    assert!(yes(&[number(1), number(2), vec![op::SWAP], number(1), vec![op::SAME, op::MUST, op::DROP]]));
    assert!(yes(&[number(5), number(6), vec![op::COPY, 1], number(5), vec![op::SAME, op::MUST]]));
    assert!(!yes(&[number(5), vec![op::COPY, 1]]) && !yes(&[vec![op::DROP]]) && !yes(&[number(1), vec![op::SWAP]]));
    assert!(yes(&vec![number(1); DEEP]) && !yes(&vec![number(1); DEEP + 1]), "too deep");
    let large = bytes(&[0; 8_192]);
    assert!(
        yes(&vec![large.clone(); 1]) && !yes(&[vec![large; 1], vec![vec![op::COPY, 0]; 8]].concat()),
        "too much held"
    );
    assert!(
        yes(&[vec![bytes(&[0; 8_192])], vec![vec![op::COPY, 0, op::DROP]; 10]].concat()),
        "what is dropped is not held"
    );
}

/// One step may hash all that is held: 16 kB of code that copies and hashes a 32 kB value would hash 175 MB.
#[test]
fn a_call_moves_no_more_than_its_work() {
    let doubled = [vec![bytes(&[7])], vec![vec![op::COPY, 0, op::JOIN]; 15]].concat();
    let hashed = |times| yes(&[doubled.clone(), vec![vec![op::COPY, 0, op::HASH, op::DROP]; times]].concat());
    assert!(hashed(1) && !hashed(5_000), "a value hashed again and again");
    let moved = |times| yes(&[vec![bytes(&[0; 1_000])], vec![vec![op::COPY, 0, op::DROP]; times]].concat());
    assert!(moved(100) && !moved(140), "copies, though none is held");
}

#[test]
fn code_moves_forward_only_and_ends_within_its_length() {
    assert!(yes(&[skip(op::SKIP, 10), number(0), vec![op::MUST]]), "what is passed over is not run");
    assert!(yes(&[number(1), skip(op::SKIP_IF, 10), number(0), vec![op::MUST]]));
    assert!(!yes(&[number(0), skip(op::SKIP_IF, 10), number(0), vec![op::MUST]]), "not passed over");
    assert!(
        yes(&[skip(op::SKIP, 0)]) && !yes(&[skip(op::SKIP, 1)]) && !yes(&[skip(op::SKIP, u16::MAX)]),
        "past the end"
    );
    assert!(
        !yes(&[vec![op::SKIP, 0]]) && !yes(&[vec![op::NUMBER, 1, 2]]) && !yes(&[vec![op::BYTES, 2, 0, 1]]),
        "cut short"
    );
    assert!(!yes(&[vec![op::SKIP_IF + 1]]) && !yes(&[vec![255]]), "no such instruction");
    let call = Call {
        contract: &[8; 48],
        args: &[],
        tx: &[9; 64],
        first: 7,
        height: 9,
        spent: &[],
        made: &[],
        block: &|_| None,
    };
    assert!(allows(&[KIND], &call) && !allows(&[], &call) && !allows(&[KIND + 1], &call), "the kind");
    assert!(allows(&[&[KIND][..], &[op::SKIP, 0, 0].repeat(5_461)].concat(), &call));
    assert!(!allows(&[&[KIND][..], &[op::SKIP, 0, 0].repeat(5_462)].concat(), &call), "too long");
}

#[test]
fn code_reads_the_call_and_the_coins_of_its_transaction() {
    let is = |read: Vec<u8>, value: Vec<u8>| yes_with(&[read, value, vec![op::SAME, op::MUST]], &[b"first".to_vec()]);
    assert!(
        is(vec![op::CONTRACT], bytes(&[8; 48]))
            && is(vec![op::TX], bytes(&[9; 64]))
            && is(vec![op::FIRST], number(7))
            && is(vec![op::HEIGHT], number(9))
    );
    assert!(is(vec![op::ARGS], number(1)) && is([number(0), vec![op::ARG]].concat(), bytes(b"first")));
    assert!(is(vec![op::COUNT, 0], number(1)) && is(vec![op::COUNT, 1], number(2)));
    assert!(
        is([number(1), vec![op::COINS, 1]].concat(), number(19))
            && is([number(0), vec![op::COINS, 0]].concat(), number(50))
    );
    assert!(is([number(0), vec![op::ADDRESS, 1]].concat(), bytes(&[2; 48])));
    assert!(is([number(0), vec![op::CARRIES, 1]].concat(), bytes(&[])), "a coin that carries nothing");
    for none in [
        [number(3), vec![op::BLOCK]].concat(),
        [number(1), vec![op::ARG]].concat(),
        [number(2), vec![op::COINS, 1]].concat(),
        vec![op::COUNT, 2],
    ] {
        assert!(!yes_with(&[none, vec![op::DROP]], &[b"first".to_vec()]), "what is not there refuses");
    }
    let carries = Asset::Object { issuer: [3; 48], marks: tx::PUBLIC_ONLY, data: b"one".to_vec() };
    let made = [Coin { carries: Some(carries.clone()), ..coin(2, 30) }];
    let call = Call {
        contract: &[8; 48],
        args: &[],
        tx: &[9; 64],
        first: 7,
        height: 9,
        spent: &[],
        made: &made,
        block: &|height| (height == 3).then_some([6; 64]),
    };
    let reads = [number(0), vec![op::CARRIES, 1], bytes(&carries.encode()), vec![op::SAME, op::MUST]];
    assert!(allows(
        &code(&[&reads[..], &[number(3), vec![op::BLOCK], bytes(&[6; 64]), vec![op::SAME, op::MUST]]].concat()),
        &call
    ));
}

/// Relays sign a payment only where the yes is every tip's.
#[test]
fn an_answer_that_read_the_height_or_a_block_is_this_tips_alone() {
    let says = |pieces: &[&[u8]]| {
        let call = Call {
            contract: &[8; 48],
            args: &[],
            tx: &[9; 64],
            first: 7,
            height: 9,
            spent: &[],
            made: &[],
            block: &|_| Some([6; 64]),
        };
        answer(&code(&pieces.iter().map(|piece| piece.to_vec()).collect::<Vec<_>>()), &call)
    };
    let (no, block) = ([number(0), vec![op::MUST]].concat(), [number(3), vec![op::BLOCK, op::DROP]].concat());
    for tip in [&[op::HEIGHT, op::DROP][..], &block] {
        assert_eq!([says(&[tip]), says(&[tip, &no])], [Answer::Here, Answer::NotHere]);
        let over = skip(op::SKIP, u16::try_from(tip.len()).unwrap());
        assert_eq!(says(&[&over, tip]), Answer::Yes, "passed over, so not read");
    }
    let fixed = [op::FIRST, op::DROP, op::TX, op::DROP, op::CONTRACT, op::DROP, op::ARGS, op::DROP];
    assert_eq!([says(&[&fixed]), says(&[&fixed, &no])], [Answer::Yes, Answer::No]);
}

/// A signed payout: the code names a key, and pays only on that key's word over the transaction.
#[test]
fn a_signature_is_checked_as_a_word_to_a_contract_and_four_at_most() {
    let named = keys::transparent(&[7; 32], 0);
    let key = named.ml_dsa.verification_key.as_ref();
    let slip = [bytes(key), vec![op::TX], number(0), vec![op::ARG, op::SIGNED]];
    let paid = [&slip[..], &[vec![op::MUST]]].concat();
    let word = keys::contract_sign(&named, &[9; 64], [1; 32]).to_vec();
    assert!(yes_with(&paid, std::slice::from_ref(&word)));
    assert!(!yes_with(&paid, &[keys::contract_sign(&named, &[5; 64], [1; 32]).to_vec()]), "over another transaction");
    assert!(!yes_with(&paid, &[keys::t_sign(&named, &[9; 64], [1; 32]).to_vec()]), "a spend is no word to a contract");
    assert!(!yes_with(&paid, &[word[1..].to_vec()]), "no signature's length");
    let times = |n: usize| [slip.concat(), vec![op::DROP]].concat().repeat(n);
    assert!(
        yes_with(&[times(SIGNED)], std::slice::from_ref(&word)) && !yes_with(&[times(SIGNED + 1)], &[word]),
        "four a call"
    );
}

#[test]
fn a_look_at_every_coin_counts_against_the_work() {
    let made: Vec<Coin> = (0..1_000).map(|n| coin(if n < 3 { 8 } else { 2 }, 1)).collect();
    let call = Call {
        contract: &[8; 48],
        args: &[],
        tx: &[9; 64],
        first: 7,
        height: 9,
        spent: &[],
        made: &made,
        block: &|_| None,
    };
    assert!(allows(&code(&[vec![op::HELD, 1], number(3), vec![op::SAME, op::MUST]]), &call));
    let looks = |times: usize| allows(&code(&[[op::HELD, 1, op::DROP].repeat(times)]), &call);
    let each = SCAN * made.len() + 18;
    assert!(looks(WORK / each) && !looks(WORK / each + 1));
}

#[test]
fn no_bytes_make_the_machine_panic() {
    let call = Call {
        contract: &[8; 48],
        args: &[vec![1; 40]],
        tx: &[9; 64],
        first: 7,
        height: 9,
        spent: &[coin(1, 5)],
        made: &[coin(2, 4)],
        block: &|height| (height == 3).then_some([6; 64]),
    };
    let mut said = 0;
    for n in 0u32..20_000 {
        let drawn = hash(Tag::Contract, &[&n.to_le_bytes()]);
        let made: Vec<u8> = drawn.iter().map(|byte| byte % 41).collect();
        said += u32::from(allows(&[&[KIND][..], &made[..usize::from(drawn[0] % 64)]].concat(), &call));
    }
    assert!(said > 0, "some of them run to their end");
}
