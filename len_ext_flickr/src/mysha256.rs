// Sources:
// SPECIFICATION: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf

type Word = u32;

const MESSAGE_BLK_SIZE: usize = 512;
const BIT_WORD_SIZE: usize = size_of::<Word>() * 8; // size_of returns nbr of bytes

/// Shifts 'x' right by 'n' bits
///
/// # Errors
/// Returns error if 'n' is greater than or equal to the word bit width
fn shr(x: Word, shift: usize) -> Result<Word, String> {
    if shift >= BIT_WORD_SIZE {
        return Err(format!(
            "shr:: provided n: {shift} is greater than: {BIT_WORD_SIZE} "
        ));
    }

    return Ok(x >> shift);
}

/// Rotates `x` right by `n` bits within the word width.
///
/// # Errors
/// Returns an error if `n` is greater than or equal to the word width.
fn rotr(x: Word, shift: usize) -> Result<Word, String> {
    if shift >= BIT_WORD_SIZE {
        return Err(format!(
            "rotr:: provided n: {shift} is greater than: {BIT_WORD_SIZE} "
        ));
    }

    return Ok((x >> shift) | (x << (BIT_WORD_SIZE - shift)));
}

/// Addition modulo 2^BIT_WORD_SIZE
fn mod_add(x: Word, y: Word) -> Word {
    return x.wrapping_add(y);
}

/// Selects bits from `when_set` or `when_clear` according to `selector`.
///
/// For each bit position, uses the bit from `when_set` when the corresponding
/// bit in `selector` is 1; otherwise, uses the bit from `when_clear`.
fn ch(selector: Word, when_set: Word, when_clear: Word) -> Word {
    return (selector & when_set) ^ (!selector & when_clear);
}

/// Returns the bitwise majority of `x`, `y`, and `z`.
///
/// For each bit position, the result is 1 when at least two of the
/// corresponding input bits are 1.
fn maj(x: Word, y: Word, z: Word) -> Word {
    return (x & y) ^ (x & z) ^ (y & z);
}

fn sum0(x: Word) -> Result<Word, String> {
    let rot_bits_1 = 2;
    let rot_bits_2 = 13;
    let rot_bits_3 = 22;

    if rot_bits_1 >= BIT_WORD_SIZE
        || rot_bits_2 >= BIT_WORD_SIZE
        || rot_bits_3 >= BIT_WORD_SIZE
    {
        return Err(format!(
            "sum0:: rot bits values are greater than BIT_WORD_SIZE"
        ));
    }

    return Ok(rotr(x, rot_bits_1)? ^ rotr(x, rot_bits_2)? ^ rotr(x, rot_bits_3)?);
}

fn sum1(x: Word) -> Result<Word, String> {
    let rot_bits_1 = 6;
    let rot_bits_2 = 11;
    let rot_bits_3 = 25;

    if rot_bits_1 >= BIT_WORD_SIZE
        || rot_bits_2 >= BIT_WORD_SIZE
        || rot_bits_3 >= BIT_WORD_SIZE
    {
        return Err(format!(
            "sum1:: rot bits values are greater than BIT_WORD_SIZE"
        ));
    }

    return Ok(rotr(x, rot_bits_1)? ^ rotr(x, rot_bits_2)? ^ rotr(x, rot_bits_3)?);
}

fn sigma0(x: Word) -> Result<Word, String> {
    let rot_bits_1 = 7;
    let rot_bits_2 = 18;
    let shift_bits = 3;

    if rot_bits_1 >= BIT_WORD_SIZE
        || rot_bits_2 >= BIT_WORD_SIZE
        || shift_bits >= BIT_WORD_SIZE
    {
        return Err(format!(
            "sigma0:: rot bits values are greater than BIT_WORD_SIZE"
        ));
    }

    return Ok(rotr(x, rot_bits_1)? ^ rotr(x, rot_bits_2)? ^ shr(x, shift_bits)?);
}

fn sigma1(x: Word) -> Result<Word, String> {
    let rot_bits_1 = 17;
    let rot_bits_2 = 19;
    let shift_bits = 10;

    if rot_bits_1 >= BIT_WORD_SIZE
        || rot_bits_2 >= BIT_WORD_SIZE
        || shift_bits >= BIT_WORD_SIZE
    {
        return Err(format!(
            "sigma0:: rot bits values are greater than BIT_WORD_SIZE"
        ));
    }

    return Ok(rotr(x, rot_bits_1)? ^ rotr(x, rot_bits_2)? ^ shr(x, shift_bits)?);
}
