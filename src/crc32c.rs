//! Shared CRC32C (Castagnoli) helpers.
//!
//! `update` accepts/produces the raw running CRC state; `checksum` returns the
//! conventional finalized CRC32C.

const POLY: u32 = 0x82F6_3B78;

pub(crate) fn update(mut crc: u32, data: &[u8]) -> u32 {
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    crc
}

pub(crate) fn checksum(data: &[u8]) -> u32 {
    !update(0xFFFF_FFFF, data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_check_value() {
        assert_eq!(checksum(b"123456789"), 0xE306_9283);
    }
}
