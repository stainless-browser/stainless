//! Crockford's Base32, for what people write down and type.

use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Groups of 4 letters and digits, without I, L, O and U.
pub(crate) fn encode(data: &[u8]) -> Zeroizing<String> {
    let characters = (data.len() * 8).div_ceil(5);
    let mut text = Zeroizing::new(String::with_capacity(characters + characters / 4));
    for index in 0..characters {
        if index > 0 && index % 4 == 0 {
            text.push('-');
        }
        // Zeros fill the last character.
        let value = (0..5).fold(0, |value, bit| {
            let bit = index * 5 + bit;
            let byte = data.get(bit / 8).copied().unwrap_or_default();
            value << 1 | byte >> (7 - bit % 8) & 1
        });
        text.push(char::from(ALPHABET[usize::from(value)]));
    }
    text
}

/// Accepts lower case, spaces, dashes, and letters that look like digits. Nothing if a character
/// is wrong, missing or too many.
pub(crate) fn decode<const N: usize>(text: &str) -> Option<Zeroizing<[u8; N]>> {
    let mut data = Zeroizing::new([0; N]);
    let mut count = 0;
    for character in text.chars() {
        if character == '-' || character.is_ascii_whitespace() {
            continue;
        }
        let character = match character.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        };
        let value = ALPHABET
            .iter()
            .position(|&known| char::from(known) == character)?;
        for bit in 0..5 {
            let set = value >> (4 - bit) & 1 == 1;
            let bit = count * 5 + bit;
            match data.get_mut(bit / 8) {
                Some(byte) => *byte |= u8::from(set) << (7 - bit % 8),
                None if set => return None,
                None => {}
            }
        }
        count += 1;
    }
    (count == (N * 8).div_ceil(5)).then_some(data)
}
