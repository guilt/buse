//! Minimal S3-style block service over HTTP, plus an `S3BlockDevice` client
//! driver that stores fixed-size blocks as path-style objects.
//!
//! The example is intentionally dependency-free and self-contained:
//!
//! * [`S3Server`] is a tiny in-memory HTTP server implementing `GET`, `PUT`
//!   and `DELETE` for object paths `/<bucket>/blocks/<16-hex-index>`.
//!   It is a path-style teaching stand-in for an S3-compatible service (no
//!   authentication or AWS SigV4; not for production).
//! * [`S3BlockDevice`] implements [`buse::BlockDevice`] over HTTP. Reads fetch
//!   objects (missing objects read as zeroes), writes use full-block `PUT`s
//!   or read-modify-write for partial blocks, and `discard` deletes full
//!   blocks or zeroes partial ranges.
//!
//! Run the self-contained client/server demo:
//!
//! ```sh
//! cargo run --example s3_block
//! ```
//!
//! Or run a standalone server and probe it from another terminal:
//!
//! ```sh
//! cargo run --example s3_block -- server 127.0.0.1:9000
//! cargo run --example s3_block -- client http://127.0.0.1:9000 buse 64K
//! ```

use buse::backends::parse_size;
use buse::block::check_bounds;
use buse::{BlockDevice, Error, Result};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_OBJECT_SIZE: usize = 64 * 1024 * 1024;

#[derive(Default)]
struct ObjectStore {
    objects: RwLock<HashMap<String, Vec<u8>>>,
}

impl ObjectStore {
    fn get(&self, key: &str) -> Option<Vec<u8>> {
        self.objects
            .read()
            .expect("s3 object store poisoned")
            .get(key)
            .cloned()
    }

    fn put(&self, key: String, body: Vec<u8>) {
        self.objects
            .write()
            .expect("s3 object store poisoned")
            .insert(key, body);
    }

    fn delete(&self, key: &str) {
        self.objects
            .write()
            .expect("s3 object store poisoned")
            .remove(key);
    }
}

/// A minimal in-memory path-style HTTP object server for the example client.
pub struct S3Server {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl S3Server {
    /// Bind `addr` and start accepting HTTP requests on a background thread.
    pub fn start(addr: &str) -> Result<Self> {
        let listener = TcpListener::bind(addr)?;
        let local = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let store = Arc::new(ObjectStore::default());
        let thread = thread::Builder::new()
            .name("s3-block-server".to_string())
            .spawn(move || {
                while !stop_thread.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let store = Arc::clone(&store);
                            let _ = thread::Builder::new()
                                .name("s3-block-conn".to_string())
                                .spawn(move || {
                                    let _ = handle_connection(stream, store);
                                });
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            addr: local,
            stop,
            thread: Some(thread),
        })
    }

    /// Address the server is listening on (useful with port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Base HTTP URL for an [`S3BlockDevice`] client.
    pub fn endpoint(&self) -> String {
        format!("http://{}", self.local_addr())
    }
}

impl Drop for S3Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn handle_connection(mut stream: TcpStream, store: Arc<ObjectStore>) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let mut request_parts = request_line.split_whitespace();
    let method = request_parts.next().unwrap_or("").to_string();
    let target = request_parts.next().unwrap_or("").to_string();

    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = match value.trim().parse::<usize>() {
                    Ok(length) => length,
                    Err(_) => {
                        write_response(&mut stream, 400, "Bad Request", b"bad content-length")?;
                        return Ok(());
                    }
                };
            }
        }
    }
    if content_length > MAX_OBJECT_SIZE {
        write_response(&mut stream, 413, "Payload Too Large", b"object too large")?;
        return Ok(());
    }

    let Some(key) = object_key_from_target(&target) else {
        write_response(&mut stream, 400, "Bad Request", b"expected /<bucket>/<key>")?;
        return Ok(());
    };

    match method.as_str() {
        "GET" => match store.get(key) {
            Some(body) => write_response(&mut stream, 200, "OK", &body)?,
            None => write_response(&mut stream, 404, "Not Found", b"not found")?,
        },
        "PUT" => {
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body)?;
            store.put(key.to_string(), body);
            write_response(&mut stream, 200, "OK", b"")?;
        }
        "DELETE" => {
            store.delete(key);
            write_response(&mut stream, 204, "No Content", b"")?;
        }
        _ => write_response(&mut stream, 405, "Method Not Allowed", b"")?,
    }
    Ok(())
}

fn object_key_from_target(target: &str) -> Option<&str> {
    let path = target.split('?').next().unwrap_or(target);
    let key = path.strip_prefix('/')?;
    if key.contains("..") || key.contains('\\') {
        return None;
    }
    let (bucket, object) = key.split_once('/')?;
    if bucket.is_empty() || object.is_empty() {
        return None;
    }
    Some(key)
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &[u8],
) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/octet-stream\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn http_request(
    endpoint: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<HttpResponse> {
    let mut stream = TcpStream::connect(endpoint)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let host = endpoint.split('/').next().unwrap_or(endpoint);
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    if let Some(body) = body {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes())?;
    if let Some(body) = body {
        stream.write_all(body)?;
    }
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader.read_line(&mut status_line)? == 0 {
        return Err(Error::protocol("s3: empty HTTP response"));
    }
    let status = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| Error::protocol("s3: malformed HTTP status line"))?
        .parse::<u16>()
        .map_err(|_| Error::protocol("s3: invalid HTTP status code"))?;

    let mut content_length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = Some(
                    value
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| Error::protocol("s3: invalid Content-Length"))?,
                );
            }
        }
    }
    let mut response_body = Vec::new();
    match content_length {
        Some(length) => {
            response_body.resize(length, 0);
            reader.read_exact(&mut response_body)?;
        }
        None => {
            reader.read_to_end(&mut response_body)?;
        }
    }
    Ok(HttpResponse {
        status,
        body: response_body,
    })
}

/// Block-device client driver backed by fixed-size objects in an S3-style
/// HTTP object store.
pub struct S3BlockDevice {
    endpoint: String,
    bucket: String,
    size: u64,
    block_size: usize,
    read_only: bool,
}

impl S3BlockDevice {
    /// Create a client device of `size` bytes using fixed-size object blocks.
    ///
    /// `endpoint` accepts `host:port` or `http://host:port`. `bucket` must be
    /// non-empty and contain no slashes or whitespace. Existing objects are
    /// reused; missing objects read as zeroes.
    pub fn new(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        size: u64,
        block_size: usize,
        read_only: bool,
    ) -> Result<Self> {
        let endpoint = endpoint.into();
        let trimmed = endpoint.trim();
        let trimmed = trimmed.strip_prefix("http://").unwrap_or(trimmed);
        let endpoint = trimmed.trim_end_matches('/').to_string();
        if endpoint.is_empty() {
            return Err(Error::invalid("s3: endpoint must not be empty"));
        }
        let bucket = bucket.into();
        if bucket.is_empty()
            || bucket
                .chars()
                .any(|ch| ch == '/' || ch.is_whitespace() || ch.is_control())
        {
            return Err(Error::invalid(
                "s3: bucket must be non-empty and contain no slash or whitespace",
            ));
        }
        if size == 0 {
            return Err(Error::invalid("s3: device size must be greater than zero"));
        }
        if block_size == 0 || u32::try_from(block_size).is_err() {
            return Err(Error::invalid(
                "s3: block size must be greater than zero and fit in u32",
            ));
        }
        Ok(Self {
            endpoint,
            bucket,
            size,
            block_size,
            read_only,
        })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn bucket(&self) -> &str {
        &self.bucket
    }

    pub fn block_bytes(&self) -> usize {
        self.block_size
    }

    fn block_path(&self, block: u64) -> String {
        format!("/{}/blocks/{block:016x}", self.bucket)
    }

    fn read_block(&self, block: u64) -> Result<Option<Vec<u8>>> {
        let path = self.block_path(block);
        let response = http_request(&self.endpoint, "GET", &path, None)?;
        match response.status {
            200 => Ok(Some(response.body)),
            404 => Ok(None),
            status => Err(Error::protocol(format!(
                "s3: GET {path} returned HTTP {status}"
            ))),
        }
    }

    fn write_block(&self, block: u64, data: &[u8]) -> Result<()> {
        let path = self.block_path(block);
        let response = http_request(&self.endpoint, "PUT", &path, Some(data))?;
        if (200..300).contains(&response.status) {
            Ok(())
        } else {
            Err(Error::protocol(format!(
                "s3: PUT {path} returned HTTP {}",
                response.status
            )))
        }
    }

    fn delete_block(&self, block: u64) -> Result<()> {
        let path = self.block_path(block);
        let response = http_request(&self.endpoint, "DELETE", &path, None)?;
        if (200..300).contains(&response.status) || response.status == 404 {
            Ok(())
        } else {
            Err(Error::protocol(format!(
                "s3: DELETE {path} returned HTTP {}",
                response.status
            )))
        }
    }

    fn zero_block_range(&self, block: u64, start: usize, len: usize) -> Result<()> {
        let Some(mut data) = self.read_block(block)? else {
            return Ok(());
        };
        data.resize(self.block_size, 0);
        let end = start.saturating_add(len).min(self.block_size);
        if start < end {
            data[start..end].fill(0);
        }
        self.write_block(block, &data)
    }
}

impl BlockDevice for S3BlockDevice {
    fn size(&self) -> u64 {
        self.size
    }

    fn block_size(&self) -> u32 {
        self.block_size as u32
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_at(&self, offset: u64, mut buf: &mut [u8]) -> Result<()> {
        check_bounds(self.size, offset, buf.len() as u64)?;
        let mut pos = offset;
        while !buf.is_empty() {
            let block = pos / self.block_size as u64;
            let within = (pos % self.block_size as u64) as usize;
            let take = (self.block_size - within).min(buf.len());
            if let Some(bytes) = self.read_block(block)? {
                let available = bytes.len().min(self.block_size);
                if within < available {
                    let n = take.min(available - within);
                    buf[..n].copy_from_slice(&bytes[within..within + n]);
                    buf[n..take].fill(0);
                } else {
                    buf[..take].fill(0);
                }
            } else {
                buf[..take].fill(0);
            }
            pos += take as u64;
            buf = &mut buf[take..];
        }
        Ok(())
    }

    fn write_at(&self, offset: u64, mut buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, buf.len() as u64)?;
        let mut pos = offset;
        while !buf.is_empty() {
            let block = pos / self.block_size as u64;
            let within = (pos % self.block_size as u64) as usize;
            let take = (self.block_size - within).min(buf.len());
            if within == 0 && take == self.block_size {
                self.write_block(block, &buf[..take])?;
            } else {
                let existing = self.read_block(block)?;
                let mut data = vec![0u8; self.block_size];
                if let Some(bytes) = existing {
                    let n = bytes.len().min(self.block_size);
                    data[..n].copy_from_slice(&bytes[..n]);
                }
                data[within..within + take].copy_from_slice(&buf[..take]);
                self.write_block(block, &data)?;
            }
            pos += take as u64;
            buf = &buf[take..];
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        Ok(())
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(self.size, offset, len)?;
        let mut pos = offset;
        let mut remaining = len;
        while remaining > 0 {
            let block = pos / self.block_size as u64;
            let within = (pos % self.block_size as u64) as usize;
            let take = (self.block_size - within).min(remaining as usize);
            if within == 0 && take == self.block_size {
                self.delete_block(block)?;
            } else {
                self.zero_block_range(block, within, take)?;
            }
            pos += take as u64;
            remaining -= take as u64;
        }
        Ok(())
    }
}

const HELP: &str = "\
usage: s3_block [COMMAND] [ARGS]

Commands:
  demo                             start an in-process server and exercise the client (default)
  server [ADDR]                    serve in-memory block objects (default 127.0.0.1:9000)
  client [ENDPOINT] [BUCKET] [SIZE] probe an existing server (default http://127.0.0.1:9000 buse 64K)
  -h, --help                       show this help

This is a minimal path-style HTTP teaching example, not an authenticated S3 client.";

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        None | Some("demo") => demo(),
        Some("server") => {
            let addr = args.get(1).map(String::as_str).unwrap_or("127.0.0.1:9000");
            let server = S3Server::start(addr)?;
            println!(
                "serving S3-style block objects on {} (Ctrl-C to stop)",
                server.endpoint()
            );
            loop {
                thread::park();
            }
        }
        Some("client") => {
            let endpoint = args
                .get(1)
                .cloned()
                .unwrap_or_else(|| "http://127.0.0.1:9000".to_string());
            let bucket = args.get(2).cloned().unwrap_or_else(|| "buse".to_string());
            let size = match args.get(3) {
                Some(value) => parse_size(value)?,
                None => 64 * 1024,
            };
            let device = S3BlockDevice::new(endpoint, bucket, size, 4096, false)?;
            println!(
                "client for {} (bucket '{}'): {} bytes, {} byte objects",
                device.endpoint(),
                device.bucket(),
                device.size(),
                device.block_bytes()
            );
            probe(&device)
        }
        Some("-h" | "--help") => {
            println!("{HELP}");
            Ok(())
        }
        Some(other) => Err(Error::invalid(format!(
            "s3_block: unknown command '{other}' (try --help)"
        ))),
    }
}

fn demo() -> Result<()> {
    let server = S3Server::start("127.0.0.1:0")?;
    let device = S3BlockDevice::new(server.endpoint(), "buse", 4 * 4096, 4096, false)?;
    println!("embedded S3-style HTTP server: {}", server.endpoint());
    println!(
        "S3BlockDevice: {} bytes, {} byte objects, read_only={}",
        device.size(),
        device.block_bytes(),
        device.read_only()
    );
    probe(&device)
}

fn probe(device: &S3BlockDevice) -> Result<()> {
    let len = (device.size().min(9000)) as usize;
    let offset = (device.size() as usize - len) / 3;
    let mut expected = vec![0u8; len];
    for (index, byte) in expected.iter_mut().enumerate() {
        *byte = (index as u8).wrapping_mul(31).wrapping_add(17);
    }
    device.write_at(offset as u64, &expected)?;
    let mut actual = vec![0u8; len];
    device.read_at(offset as u64, &mut actual)?;
    if actual != expected {
        return Err(Error::protocol("s3: read-back mismatch"));
    }
    println!(
        "wrote and verified {len} bytes at unaligned offset {offset} \
         (spanning {} objects)",
        (offset + len).div_ceil(device.block_bytes()) - offset / device.block_bytes()
    );
    device.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("s3_block: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_client_roundtrip_unaligned_cross_block_and_discard() {
        let server = S3Server::start("127.0.0.1:0").unwrap();
        let endpoint = server.endpoint();
        let size = 4 * 4096;
        let device = S3BlockDevice::new(endpoint.clone(), "buse", size, 4096, false).unwrap();
        assert_eq!(device.size(), size);
        assert_eq!(device.block_size(), 4096);
        assert!(!device.read_only());
        assert_eq!(device.bucket(), "buse");
        assert_eq!(device.endpoint(), endpoint.trim_start_matches("http://"));

        let mut model = vec![0u8; size as usize];
        let mut initial = vec![0xFFu8; 32];
        device.read_at(0, &mut initial).unwrap();
        assert_eq!(initial, vec![0u8; 32]);

        // Unaligned write spanning a partial first block, a whole middle
        // block, and a partial final block.
        let data: Vec<u8> = (0..9000)
            .map(|index| (index as u8).wrapping_mul(29).wrapping_add(5))
            .collect();
        let offset = 123usize;
        device.write_at(offset as u64, &data).unwrap();
        model[offset..offset + data.len()].copy_from_slice(&data);

        // Partial update across a block boundary exercises read-modify-write.
        let patch: Vec<u8> = (0..777).map(|index| (index as u8) ^ 0xA5).collect();
        let patch_offset = 2 * 4096 - 17;
        device.write_at(patch_offset as u64, &patch).unwrap();
        model[patch_offset..patch_offset + patch.len()].copy_from_slice(&patch);

        // Full-block fast path.
        let full = vec![0x5A; 4096];
        device.write_at(4096, &full).unwrap();
        model[4096..8192].copy_from_slice(&full);

        let mut actual = vec![0u8; size as usize];
        device.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, model);

        // Full-block discard deletes the object; partial discard zeroes only
        // the requested range.
        device.discard(0, 4096).unwrap();
        model[..4096].fill(0);
        device.discard(4096 + 100, 50).unwrap();
        model[4096 + 100..4096 + 150].fill(0);
        device.flush().unwrap();

        let mut actual = vec![0u8; size as usize];
        device.read_at(0, &mut actual).unwrap();
        assert_eq!(actual, model);

        let mut last = [0u8; 1];
        assert!(device.read_at(size, &mut last).is_err());
        assert!(device.write_at(size - 1, &[0u8; 2]).is_err());
        assert!(device.discard(size, 1).is_err());

        let read_only = S3BlockDevice::new(endpoint, "buse", size, 4096, true).unwrap();
        assert!(read_only.read_only());
        assert!(matches!(
            read_only.write_at(0, &[0u8; 512]),
            Err(Error::ReadOnly)
        ));
        assert!(matches!(read_only.discard(0, 512), Err(Error::ReadOnly)));
    }

    #[test]
    fn s3_client_constructor_validates_configuration() {
        assert!(S3BlockDevice::new("", "buse", 4096, 4096, false).is_err());
        assert!(S3BlockDevice::new("http://", "buse", 4096, 4096, false).is_err());
        assert!(S3BlockDevice::new("127.0.0.1:1", "", 4096, 4096, false).is_err());
        assert!(S3BlockDevice::new("127.0.0.1:1", "a/b", 4096, 4096, false).is_err());
        assert!(S3BlockDevice::new("127.0.0.1:1", "buse", 0, 4096, false).is_err());
        assert!(S3BlockDevice::new("127.0.0.1:1", "buse", 4096, 0, false).is_err());
    }
}
