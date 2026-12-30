// Sources:
// SPECIFICATION: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf

pub fn sha256(msg: &str) -> Result<String, String> {
    let padded_msg = apply_padding(msg.as_bytes());

    // We convert the padded message into big-endian 32-bit words.
    // Each 512-bit SHA-256 block contains 16 32-bit words.
    let words = vec_u8_to_u32_be(&padded_msg);

    return _sha256(&words);
}

fn _sha256(words: &[u32]) -> Result<String, String> {
    let sha_block_size = 16;
    let n_sha_blocks = words.len() / sha_block_size;
    let mut hashes = INITIAL_H.to_vec();

    for block_idx in 1..=n_sha_blocks {
        let mut wt = vec![];

        for j in ((block_idx - 1) * sha_block_size)..(block_idx * sha_block_size) {
            wt.push(words[j]);
        }

        for t in 16..64 {
            wt.push(
                sigma1(wt[t - 2])? + wt[t - 7] + sigma0(wt[t - 15] + wt[t - 16])?,
            );
        }

        let mut a = hashes[0];
        let mut b = hashes[1];
        let mut c = hashes[2];
        let mut d = hashes[3];
        let mut e = hashes[4];
        let mut f = hashes[5];
        let mut g = hashes[6];
        let mut h = hashes[7];

        for t in 0..64 {
            let t_1 = h + sum1(3)? + ch(e, f, g) + K[t] + wt[t];
            let t_2 = sum0(a)? + maj(a, b, c);
            h = g;
            g = f;
            f = e;
            e = d + t_1;
            d = c;
            c = b;
            b = a;
            a = t_1 + t_2;
        }

        hashes[0] = a + hashes[0];
        hashes[1] = b + hashes[1];
        hashes[2] = c + hashes[2];
        hashes[3] = d + hashes[3];
        hashes[4] = e + hashes[4];
        hashes[5] = f + hashes[5];
        hashes[6] = g + hashes[6];
        hashes[7] = h + hashes[7];
    }

    return Ok(hashes
        .iter()
        .map(|word| format!("{word:08x}"))
        .collect::<String>());
}

fn vec_u8_to_u32_be(v: &Vec<u8>) -> Vec<u32> {
    let mut res_vec = vec![];
    let n = v.len();
    let mut i = 0;

    while i < n - 4 {
        res_vec.push(u32::from_be_bytes(v[i..(i + 4)].try_into().unwrap()));
        i += 4;
    }

    return res_vec;
}

type Word = u32;

const MESSAGE_BLK_SIZE: usize = 512;
const BIT_WORD_SIZE: usize = size_of::<Word>() * 8; // size_of returns nbr of bytes

/// Applies padding to provided message bytes, so that padded message is a multiple
/// of 512.
///
/// Function doesn't modify provided message, it returns a new padded message.
fn apply_padding(msg: &[u8]) -> Vec<u8> {
    let mut padded_msg: Vec<u8> = msg.to_vec();

    // msg len in bits
    let l: u64 = (msg.len() as u64).wrapping_mul(8) as u64;
    let l_mod: u64 = l % 512;
    let val_to_sub: i64 = ((l_mod + 1) % 512) as i64;

    let mut k: i64 = (448 - val_to_sub + 512) % 512;

    // first we append '1' bit to the end of message
    let one_bit: u8 = 1 << 7;
    padded_msg.push(one_bit);

    // But by appending '1' we also append seven '0' bits, since we operate on bytes
    // So we must subtract 7 from k, since we already appended those '0' bits
    k = k - 7;

    // now we must append all zero bytes
    let zero_bytes_to_append = k / 8;

    for _ in 0..zero_bytes_to_append {
        padded_msg.push(0);
    }

    // Then we append the 64-bit block that is equal to the number l expressed
    // using a binary big-endian representation
    padded_msg.extend_from_slice(&l.to_be_bytes());

    return padded_msg;
}

/// Round constants
const K: [Word; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Initial hash values
const INITIAL_H: [Word; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
    0x1f83d9ab, 0x5be0cd19,
];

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let input = "simple";
        let expected =
            "a7a39b72f29718e653e73503210fbb597057b7a1c77d1fe321a1afcff041d4e1";
        if let Ok(output) = sha256(input) {
            assert_eq!(expected, output);
        } else {
            assert!(false);
        }
    }
}
