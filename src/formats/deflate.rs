//! Minimal raw DEFLATE (RFC 1951) decompressor used by container formats
//! (qcow2 compressed clusters). Kept dependency-free for the default build.

use crate::error::{Error, Result};

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bitbuf: u64,
    bitcount: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bitbuf: 0,
            bitcount: 0,
        }
    }

    fn ensure(&mut self, bits: u32) -> Result<()> {
        while self.bitcount < bits {
            if self.pos >= self.data.len() {
                return Err(Error::invalid("deflate: unexpected end of input"));
            }
            self.bitbuf |= u64::from(self.data[self.pos]) << self.bitcount;
            self.pos += 1;
            self.bitcount += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, bits: u32) -> Result<u32> {
        if bits == 0 {
            return Ok(0);
        }
        self.ensure(bits)?;
        let v = (self.bitbuf & ((1u64 << bits) - 1)) as u32;
        self.bitbuf >>= bits;
        self.bitcount -= bits;
        Ok(v)
    }

    fn read_bit(&mut self) -> Result<u32> {
        self.read_bits(1)
    }

    fn align_byte(&mut self) {
        let drop = self.bitcount % 8;
        if drop != 0 {
            self.bitbuf >>= drop;
            self.bitcount -= drop;
        }
    }

    fn read_byte_aligned(&mut self) -> Result<u8> {
        if self.bitcount >= 8 {
            let b = (self.bitbuf & 0xFF) as u8;
            self.bitbuf >>= 8;
            self.bitcount -= 8;
            return Ok(b);
        }
        if self.pos >= self.data.len() {
            return Err(Error::invalid("deflate: unexpected end of input"));
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }
}

struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(Error::invalid("deflate: invalid Huffman code length"));
            }
            counts[len as usize] += 1;
        }
        // Over-subscribed code sets are invalid. Incomplete sets are tolerated
        // (the distance alphabet may be empty for a literal-only block).
        let mut left: i32 = 1;
        for count in counts.iter().skip(1) {
            left <<= 1;
            left -= i32::from(*count);
            if left < 0 {
                return Err(Error::invalid("deflate: over-subscribed Huffman code"));
            }
        }
        let max_len = (1..16).rev().find(|&i| counts[i] != 0).unwrap_or(0);
        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for len in 1..16 {
            offsets[len] = total;
            total += counts[len] as usize;
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let slot = offsets[len as usize];
                symbols[slot] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        let _ = max_len;
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..=15 {
            code |= reader.read_bit()? as i32;
            let count = i32::from(self.counts[len]);
            if code - first < count {
                let at = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(at)
                    .copied()
                    .ok_or_else(|| Error::invalid("deflate: invalid Huffman symbol"));
            }
            index += count;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(Error::invalid("deflate: invalid Huffman code"))
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn fixed_trees() -> Result<(Huffman, Huffman)> {
    let mut lit_lengths = vec![0u8; 288];
    for (i, item) in lit_lengths.iter_mut().enumerate() {
        *item = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let dist_lengths = vec![5u8; 32];
    Ok((
        Huffman::from_lengths(&lit_lengths)?,
        Huffman::from_lengths(&dist_lengths)?,
    ))
}

fn read_dynamic_trees(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman)> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(Error::invalid("deflate: invalid dynamic Huffman counts"));
    }
    let mut cl_lengths = vec![0u8; 19];
    for &idx in CODE_LENGTH_ORDER.iter().take(hclen) {
        cl_lengths[idx] = reader.read_bits(3)? as u8;
    }
    let cl_tree = Huffman::from_lengths(&cl_lengths)?;
    let mut lengths = Vec::with_capacity(hlit + hdist);
    let total = hlit + hdist;
    while lengths.len() < total {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| Error::invalid("deflate: repeat with no previous length"))?;
                let repeat = reader.read_bits(2)? as usize + 3;
                for _ in 0..repeat {
                    lengths.push(prev);
                }
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                lengths.extend(std::iter::repeat_n(0u8, repeat));
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                lengths.extend(std::iter::repeat_n(0u8, repeat));
            }
            _ => return Err(Error::invalid("deflate: invalid code-length symbol")),
        }
        if lengths.len() > total {
            return Err(Error::invalid("deflate: code-length repeat overflows"));
        }
    }
    let lit_tree = Huffman::from_lengths(&lengths[..hlit])?;
    let dist_tree = Huffman::from_lengths(&lengths[hlit..])?;
    Ok((lit_tree, dist_tree))
}

fn inflate_block(
    reader: &mut BitReader<'_>,
    lit_tree: &Huffman,
    dist_tree: &Huffman,
    out: &mut Vec<u8>,
    limit: usize,
) -> Result<()> {
    loop {
        if out.len() >= limit {
            return Ok(());
        }
        let sym = lit_tree.decode(reader)?;
        if sym == 256 {
            return Ok(());
        }
        if sym < 256 {
            out.push(sym as u8);
            continue;
        }
        let idx = (sym - 257) as usize;
        if idx >= LENGTH_BASE.len() {
            return Err(Error::invalid("deflate: invalid length symbol"));
        }
        let mut length = usize::from(LENGTH_BASE[idx]);
        let extra = LENGTH_EXTRA[idx];
        if extra != 0 {
            length += reader.read_bits(u32::from(extra))? as usize;
        }
        let dsym = dist_tree.decode(reader)? as usize;
        if dsym >= DIST_BASE.len() {
            return Err(Error::invalid("deflate: invalid distance symbol"));
        }
        let mut dist = usize::from(DIST_BASE[dsym]);
        let dextra = DIST_EXTRA[dsym];
        if dextra != 0 {
            dist += reader.read_bits(u32::from(dextra))? as usize;
        }
        if dist == 0 || dist > out.len() {
            return Err(Error::invalid("deflate: distance exceeds output"));
        }
        if out.len() + length > limit {
            return Err(Error::invalid("deflate: output exceeds limit"));
        }
        for _ in 0..length {
            let b = out[out.len() - dist];
            out.push(b);
        }
    }
}

/// Decompress a raw DEFLATE stream, stopping after `limit` output bytes.
pub fn inflate_raw(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    let mut reader = BitReader::new(input);
    let mut out = Vec::with_capacity(limit.min(1 << 20));
    loop {
        if out.len() >= limit {
            return Ok(out);
        }
        let final_block = reader.read_bit()? != 0;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len =
                    u16::from_le_bytes([reader.read_byte_aligned()?, reader.read_byte_aligned()?]);
                let nlen =
                    u16::from_le_bytes([reader.read_byte_aligned()?, reader.read_byte_aligned()?]);
                if len != !nlen {
                    return Err(Error::invalid("deflate: stored block length mismatch"));
                }
                let len = usize::from(len);
                if out.len() + len > limit {
                    return Err(Error::invalid("deflate: stored block exceeds limit"));
                }
                for _ in 0..len {
                    out.push(reader.read_byte_aligned()?);
                }
            }
            1 => {
                let (lit, dist) = fixed_trees()?;
                inflate_block(&mut reader, &lit, &dist, &mut out, limit)?;
            }
            2 => {
                let (lit, dist) = read_dynamic_trees(&mut reader)?;
                inflate_block(&mut reader, &lit, &dist, &mut out, limit)?;
            }
            _ => return Err(Error::invalid("deflate: reserved block type")),
        }
        if final_block {
            return Ok(out);
        }
    }
}

/// Decompress a zlib-wrapped DEFLATE stream (used by VMDK compressed grains),
/// stopping after `limit` output bytes.
pub fn inflate_zlib(input: &[u8], limit: usize) -> Result<Vec<u8>> {
    if input.len() < 6 {
        return Err(Error::invalid("deflate: zlib stream is too short"));
    }
    let cmf = input[0];
    let flg = input[1];
    if cmf & 0x0F != 8 || (cmf >> 4) > 7 {
        return Err(Error::invalid("deflate: invalid zlib compression method"));
    }
    if (u16::from(cmf) * 256 + u16::from(flg)) % 31 != 0 {
        return Err(Error::invalid("deflate: invalid zlib header checksum"));
    }
    let header = if flg & 0x20 != 0 { 6 } else { 2 };
    if input.len() < header + 4 {
        return Err(Error::invalid("deflate: zlib stream is too short"));
    }
    if limit == 0 {
        return Ok(Vec::new());
    }
    inflate_raw(&input[header..], limit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflate_raw_literal_stream() {
        // zlib raw-deflate of b"hello hello hello hello\n".
        let input = [
            0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8, 0x40, 0x27, 0xb9, 0x00,
        ];
        let out = inflate_raw(&input, 24).unwrap();
        assert_eq!(out, b"hello hello hello hello\n");
    }
}
