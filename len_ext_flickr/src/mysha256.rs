// Sources:
// https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
// https://passwork.pro/blog/how-sha256-works/

type Word = u32;

const MESSAGE_BLK_SIZE: usize = 512;
const BIT_WORD_SIZE: usize = size_of::<Word>() * 8; // size_of returns nbr of bytes

fn shr(x: Word, n: usize) -> Result<Word, String> {
    if (n >= BIT_WORD_SIZE) {
        return Err(format!(
            "shr:: provided n: {n} is greater than: {BIT_WORD_SIZE} "
        ));
    }

    return Ok(x >> n);
}
