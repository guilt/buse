use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Default in-memory read cache capacity (16 MiB).
pub const DEFAULT_CACHE_SIZE: usize = 16 * 1024 * 1024;
const SECTOR: u64 = 512;

struct Entry {
    data: Vec<u8>,
    last_used: u64,
}

struct CacheState {
    entries: HashMap<u64, Entry>,
    tick: u64,
}

/// Caching wrapper: a bounded in-memory read cache over one member device.
///
/// Reads are cached in aligned 512-byte sectors with least-recently-used
/// eviction. Writes go straight through to the member (write-through) and
/// invalidate overlapping cached sectors, so reads always observe committed
/// writes. The device is read-only when its member is read-only.
pub struct Cache {
    inner: Arc<dyn BlockDevice>,
    capacity: usize,
    state: Mutex<CacheState>,
}

impl Cache {
    /// Wrap `inner` with a cache holding at most `capacity_bytes` of sectors.
    pub fn new(inner: Arc<dyn BlockDevice>, capacity_bytes: usize) -> Result<Self> {
        if capacity_bytes == 0 {
            return Err(Error::invalid(
                "cache: capacity must be greater than zero bytes",
            ));
        }
        let capacity = usize::try_from((capacity_bytes as u64).div_ceil(SECTOR))
            .map_err(|_| Error::invalid("cache: capacity is too large"))?
            .max(1);
        Ok(Self {
            inner,
            capacity,
            state: Mutex::new(CacheState {
                entries: HashMap::new(),
                tick: 0,
            }),
        })
    }

    fn sector_len(&self, sector: u64) -> usize {
        let start = sector * SECTOR;
        (self.inner.size() - start).min(SECTOR) as usize
    }

    fn sector(&self, sector: u64) -> Result<Vec<u8>> {
        {
            let mut state = self.state.lock().expect("cache state poisoned");
            state.tick = state.tick.wrapping_add(1);
            let tick = state.tick;
            if let Some(entry) = state.entries.get_mut(&sector) {
                entry.last_used = tick;
                return Ok(entry.data.clone());
            }
        }
        let len = self.sector_len(sector);
        let mut data = vec![0u8; len];
        self.inner.read_at(sector * SECTOR, &mut data)?;
        {
            let mut state = self.state.lock().expect("cache state poisoned");
            state.tick = state.tick.wrapping_add(1);
            let tick = state.tick;
            if !state.entries.contains_key(&sector) && state.entries.len() >= self.capacity {
                if let Some(oldest) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(key, _)| *key)
                {
                    state.entries.remove(&oldest);
                }
            }
            state.entries.insert(
                sector,
                Entry {
                    data: data.clone(),
                    last_used: tick,
                },
            );
        }
        Ok(data)
    }

    fn invalidate_range(&self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let first = offset / SECTOR;
        let last = (offset + len - 1) / SECTOR;
        let mut state = self.state.lock().expect("cache state poisoned");
        for sector in first..=last {
            state.entries.remove(&sector);
        }
    }
}

impl BlockDevice for Cache {
    fn size(&self) -> u64 {
        self.inner.size()
    }

    fn block_size(&self) -> u32 {
        self.inner.block_size()
    }

    fn read_only(&self) -> bool {
        self.inner.read_only()
    }

    fn read_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size(), offset, buf.len() as u64)?;
        let mut pos = offset;
        while !buf.is_empty() {
            let sector = pos / SECTOR;
            let within = (pos % SECTOR) as usize;
            let data = self.sector(sector)?;
            let take = (data.len().saturating_sub(within)).min(buf.len());
            if take == 0 {
                return Err(Error::invalid("cache: short cached sector"));
            }
            buf[..take].copy_from_slice(&data[within..within + take]);
            pos += take as u64;
            buf = &mut buf[take..];
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.inner.read_only() {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size(), offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        self.inner.write_at(offset, buf)?;
        self.invalidate_range(offset, buf.len() as u64);
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        self.inner.flush()
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.inner.read_only() {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size(), offset, len)?;
        self.inner.discard(offset, len)?;
        self.invalidate_range(offset, len);
        Ok(())
    }
}
