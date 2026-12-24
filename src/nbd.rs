//! Minimal NBD (Network Block Device) server implementing fixed-newstyle
//! negotiation and the simple reply transmission protocol.
//!
//! This is the portable transport used by `buse`: any backend can be served
//! over TCP or a Unix socket, and attached with Linux's `ublk` NBD target,
//! `nbd-client`, or any NBD client. On macOS 14+, Apple Virtualization.framework's
//! `VZNetworkBlockDeviceStorageDeviceAttachment` can consume an export as a
//! guest VM virtio-blk disk.

use crate::block::BlockDevice;
use crate::error::{Error, Result};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;

const NBD_MAGIC: u64 = 0x4e42_444d_4147_4943; // "NBDMAGIC"
const NBD_OPTS_MAGIC: u64 = 0x4948_4156_454f_5054; // "IHAVEOPT"
const NBD_REP_MAGIC: u64 = 0x0003_e889_0455_65a9;
const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;

const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1 << 0;
const NBD_FLAG_NO_ZEROES: u16 = 1 << 1;
const NBD_FLAG_C_FIXED_NEWSTYLE: u32 = 1 << 0;
const NBD_FLAG_C_NO_ZEROES: u32 = 1 << 1;

const NBD_FLAG_HAS_FLAGS: u16 = 1 << 0;
const NBD_FLAG_READ_ONLY: u16 = 1 << 1;
const NBD_FLAG_SEND_FLUSH: u16 = 1 << 2;
const NBD_FLAG_SEND_FUA: u16 = 1 << 3;
const NBD_FLAG_SEND_TRIM: u16 = 1 << 5;

const NBD_OPT_EXPORT_NAME: u32 = 1;
const NBD_OPT_ABORT: u32 = 2;
const NBD_OPT_LIST: u32 = 3;
const NBD_OPT_STARTTLS: u32 = 5;
const NBD_OPT_INFO: u32 = 6;
const NBD_OPT_GO: u32 = 7;

const NBD_REP_ACK: u16 = 1;
const NBD_REP_SERVER: u16 = 2;
const NBD_REP_INFO: u16 = 3;
const NBD_REP_ERR_UNSUP: u16 = 0x8001;
const NBD_REP_ERR_INVALID: u16 = 0x8003;
#[cfg(feature = "tls")]
const NBD_REP_ERR_TLS_REQD: u16 = 0x8005;
const NBD_REP_ERR_UNKNOWN: u16 = 0x8006;

const NBD_CMD_READ: u16 = 0;
const NBD_CMD_WRITE: u16 = 1;
const NBD_CMD_DISC: u16 = 2;
const NBD_CMD_FLUSH: u16 = 3;
const NBD_CMD_TRIM: u16 = 4;
const NBD_CMD_CACHE: u16 = 5;
const NBD_CMD_WRITE_ZEROES: u16 = 6;

const NBD_CMD_FLAG_FUA: u16 = 1 << 0;

const MAX_IO_BYTES: usize = 64 * 1024 * 1024;
const MAX_OPTION_BYTES: usize = 1024 * 1024;

/// Object-safe stream trait used for plain and TLS NBD connections.
pub(crate) trait NbdIo: Read + Write + Send {}
impl<T: Read + Write + Send> NbdIo for T {}
pub(crate) type IoStream = Box<dyn NbdIo>;

/// A stream accepted by [`NbdListener`].
pub enum Stream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Stream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Stream::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Stream::Unix(s) => s.flush(),
        }
    }
}

/// A bound NBD listener (TCP or Unix domain socket).
pub enum NbdListener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener, PathBuf),
}

impl NbdListener {
    /// Bind a TCP listener, e.g. `127.0.0.1:0` for an ephemeral port.
    pub fn tcp(addr: &str) -> Result<Self> {
        let listener = TcpListener::bind(addr)?;
        Ok(NbdListener::Tcp(listener))
    }

    /// Bind a Unix domain socket. Removes a stale socket file first.
    #[cfg(unix)]
    pub fn unix(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path)?;
        Ok(NbdListener::Unix(listener, path))
    }

    /// Address the listener is bound to (for logs / tests).
    pub fn local_addr(&self) -> io::Result<String> {
        match self {
            NbdListener::Tcp(l) => Ok(l.local_addr()?.to_string()),
            #[cfg(unix)]
            NbdListener::Unix(_, path) => Ok(path.display().to_string()),
        }
    }

    fn accept(&self) -> io::Result<Stream> {
        match self {
            NbdListener::Tcp(l) => {
                let (stream, _) = l.accept()?;
                let _ = stream.set_nodelay(true);
                Ok(Stream::Tcp(stream))
            }
            #[cfg(unix)]
            NbdListener::Unix(l, _) => {
                let (stream, _) = l.accept()?;
                Ok(Stream::Unix(stream))
            }
        }
    }
}

#[cfg(unix)]
impl Drop for NbdListener {
    fn drop(&mut self) {
        if let NbdListener::Unix(_, path) = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Serves one [`BlockDevice`] as an NBD export.
pub struct NbdServer {
    device: Arc<dyn BlockDevice>,
    export_name: String,
    read_only: bool,
    block_size: u32,
    #[cfg(feature = "tls")]
    tls: Option<Arc<crate::nbd_tls::ServerTls>>,
}

impl NbdServer {
    pub fn new(
        device: Arc<dyn BlockDevice>,
        export_name: impl Into<String>,
        read_only: bool,
    ) -> Self {
        let block_size = device.block_size().max(512);
        Self {
            device,
            export_name: export_name.into(),
            read_only,
            block_size,
            #[cfg(feature = "tls")]
            tls: None,
        }
    }

    /// Require TLS on this server using a PEM certificate chain and private
    /// key. Clients must negotiate `NBD_OPT_STARTTLS` before selecting an
    /// export; plaintext export options receive `NBD_REP_ERR_TLS_REQD`.
    #[cfg(feature = "tls")]
    pub fn with_tls(
        mut self,
        cert_path: impl AsRef<std::path::Path>,
        key_path: impl AsRef<std::path::Path>,
    ) -> Result<Self> {
        self.tls = Some(Arc::new(crate::nbd_tls::ServerTls::from_pem_files(
            cert_path.as_ref(),
            key_path.as_ref(),
            None,
        )?));
        Ok(self)
    }

    /// Require TLS and verify client certificates against `client_ca_path`.
    #[cfg(feature = "tls")]
    pub fn with_mtls(
        mut self,
        cert_path: impl AsRef<std::path::Path>,
        key_path: impl AsRef<std::path::Path>,
        client_ca_path: impl AsRef<std::path::Path>,
    ) -> Result<Self> {
        self.tls = Some(Arc::new(crate::nbd_tls::ServerTls::from_pem_files(
            cert_path.as_ref(),
            key_path.as_ref(),
            Some(client_ca_path.as_ref()),
        )?));
        Ok(self)
    }

    fn is_read_only(&self) -> bool {
        self.read_only || self.device.read_only()
    }

    fn transmission_flags(&self) -> u16 {
        let mut flags =
            NBD_FLAG_HAS_FLAGS | NBD_FLAG_SEND_FLUSH | NBD_FLAG_SEND_FUA | NBD_FLAG_SEND_TRIM;
        if self.is_read_only() {
            flags |= NBD_FLAG_READ_ONLY;
        }
        flags
    }

    fn export_matches(&self, name: &str) -> bool {
        self.export_name == "*" || self.export_name == name
    }

    /// Accept connections forever, spawning a thread per client.
    pub fn serve(self, listener: NbdListener) -> Result<()> {
        let server = Arc::new(self);
        loop {
            match listener.accept() {
                Ok(stream) => {
                    let srv = Arc::clone(&server);
                    thread::spawn(move || {
                        let stream: IoStream = Box::new(stream);
                        if let Err(e) = srv.handle_connection(stream) {
                            if !is_disconnect(&e) {
                                eprintln!("buse: nbd connection error: {e}");
                            }
                        }
                    });
                }
                Err(e) => {
                    if e.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(Error::Io(e));
                }
            }
        }
    }

    fn handle_connection(&self, mut s: IoStream) -> Result<()> {
        #[cfg(feature = "tls")]
        let mut tls_active = false;
        #[cfg(not(feature = "tls"))]
        let tls_active = false;
        // Server handshake.
        s.write_all(&NBD_MAGIC.to_be_bytes())?;
        s.write_all(&NBD_OPTS_MAGIC.to_be_bytes())?;
        s.write_all(&(NBD_FLAG_FIXED_NEWSTYLE | NBD_FLAG_NO_ZEROES).to_be_bytes())?;
        s.flush()?;

        // Client flags.
        let mut flags_buf = [0u8; 4];
        s.read_exact(&mut flags_buf)?;
        let client_flags = u32::from_be_bytes(flags_buf);
        if client_flags & NBD_FLAG_C_FIXED_NEWSTYLE == 0 {
            return Err(Error::protocol(
                "client does not support fixed newstyle negotiation",
            ));
        }
        let no_zeroes = client_flags & NBD_FLAG_C_NO_ZEROES != 0;

        // Option haggling.
        loop {
            let mut hdr = [0u8; 16];
            if !read_exact_or_eof(&mut s, &mut hdr)? {
                return Ok(());
            }
            let magic = u64::from_be_bytes(hdr[0..8].try_into().unwrap());
            if magic != NBD_OPTS_MAGIC {
                return Err(Error::protocol("bad option magic"));
            }
            let opt = u32::from_be_bytes(hdr[8..12].try_into().unwrap());
            let len = u32::from_be_bytes(hdr[12..16].try_into().unwrap()) as usize;
            if len > MAX_OPTION_BYTES {
                return Err(Error::protocol("option payload too large"));
            }
            let mut data = vec![0u8; len];
            s.read_exact(&mut data)?;

            if opt != NBD_OPT_STARTTLS && opt != NBD_OPT_ABORT {
                #[cfg(feature = "tls")]
                if self.tls.is_some() && !tls_active {
                    if opt == NBD_OPT_EXPORT_NAME {
                        return Err(Error::protocol(
                            "nbd: TLS is required before selecting an export",
                        ));
                    }
                    send_rep(&mut s, opt, NBD_REP_ERR_TLS_REQD, &[])?;
                    continue;
                }
            }

            match opt {
                NBD_OPT_STARTTLS => {
                    if !data.is_empty() {
                        send_rep(&mut s, opt, NBD_REP_ERR_INVALID, &[])?;
                        continue;
                    }
                    if tls_active {
                        send_rep(&mut s, opt, NBD_REP_ERR_INVALID, &[])?;
                        continue;
                    }
                    #[cfg(feature = "tls")]
                    if let Some(tls) = &self.tls {
                        send_rep(&mut s, opt, NBD_REP_ACK, &[])?;
                        s.flush()?;
                        s = tls.accept(s)?;
                        tls_active = true;
                        continue;
                    }
                    send_rep(&mut s, opt, NBD_REP_ERR_UNSUP, &[])?;
                }
                NBD_OPT_EXPORT_NAME => {
                    let name = String::from_utf8_lossy(&data);
                    if !self.export_matches(&name) {
                        return Err(Error::protocol(format!("unknown export '{name}'")));
                    }
                    s.write_all(&self.device.size().to_be_bytes())?;
                    s.write_all(&self.transmission_flags().to_be_bytes())?;
                    if !no_zeroes {
                        s.write_all(&[0u8; 124])?;
                    }
                    s.flush()?;
                    return self.transmission(&mut s);
                }
                NBD_OPT_GO | NBD_OPT_INFO => {
                    let is_go = opt == NBD_OPT_GO;
                    match parse_info_request(&data) {
                        Ok((name, _infos)) => {
                            if !self.export_matches(&name) {
                                send_rep(&mut s, opt, NBD_REP_ERR_UNKNOWN, &[])?;
                                continue;
                            }
                            self.send_export_info(&mut s, opt)?;
                            send_rep(&mut s, opt, NBD_REP_ACK, &[])?;
                            if is_go {
                                return self.transmission(&mut s);
                            }
                        }
                        Err(_) => {
                            send_rep(&mut s, opt, NBD_REP_ERR_INVALID, &[])?;
                        }
                    }
                }
                NBD_OPT_LIST => {
                    let name = self.export_name.as_bytes();
                    let mut payload = Vec::with_capacity(4 + name.len());
                    payload.extend_from_slice(&(name.len() as u32).to_be_bytes());
                    payload.extend_from_slice(name);
                    send_rep(&mut s, opt, NBD_REP_SERVER, &payload)?;
                    send_rep(&mut s, opt, NBD_REP_ACK, &[])?;
                }
                NBD_OPT_ABORT => {
                    send_rep(&mut s, opt, NBD_REP_ACK, &[])?;
                    return Ok(());
                }
                _ => {
                    send_rep(&mut s, opt, NBD_REP_ERR_UNSUP, &[])?;
                }
            }
        }
    }

    fn send_export_info<S: Write>(&self, s: &mut S, opt: u32) -> io::Result<()> {
        // NBD_INFO_EXPORT: 16-bit info type + 64-bit size + 16-bit flags.
        let mut export = [0u8; 12];
        export[0..2].copy_from_slice(&0u16.to_be_bytes()); // NBD_INFO_EXPORT
        export[2..10].copy_from_slice(&self.device.size().to_be_bytes());
        export[10..12].copy_from_slice(&self.transmission_flags().to_be_bytes());
        send_rep(s, opt, NBD_REP_INFO, &export)?;

        // NBD_INFO_BLOCK_SIZE: 16-bit info type + min, preferred, max.
        let bs = self.block_size.max(512);
        let mut block = [0u8; 14];
        block[0..2].copy_from_slice(&3u16.to_be_bytes()); // NBD_INFO_BLOCK_SIZE
        block[2..6].copy_from_slice(&bs.to_be_bytes());
        block[6..10].copy_from_slice(&bs.to_be_bytes());
        block[10..14].copy_from_slice(&(MAX_IO_BYTES as u32).to_be_bytes());
        send_rep(s, opt, NBD_REP_INFO, &block)?;
        Ok(())
    }

    fn transmission<S: Read + Write>(&self, s: &mut S) -> Result<()> {
        let read_only = self.is_read_only();
        let size = self.device.size();

        loop {
            let mut hdr = [0u8; 28];
            if !read_exact_or_eof(s, &mut hdr)? {
                return Ok(());
            }
            let magic = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
            if magic != NBD_REQUEST_MAGIC {
                return Err(Error::protocol("bad request magic"));
            }
            let flags = u16::from_be_bytes(hdr[4..6].try_into().unwrap());
            let cmd = u16::from_be_bytes(hdr[6..8].try_into().unwrap());
            let handle = u64::from_be_bytes(hdr[8..16].try_into().unwrap());
            let offset = u64::from_be_bytes(hdr[16..24].try_into().unwrap());
            let length = u32::from_be_bytes(hdr[24..28].try_into().unwrap()) as usize;

            match cmd {
                NBD_CMD_READ => {
                    if length > MAX_IO_BYTES {
                        send_simple_reply(s, 22, handle)?; // EINVAL
                        continue;
                    }
                    if offset.checked_add(length as u64).is_none_or(|e| e > size) {
                        send_simple_reply(s, 22, handle)?;
                        continue;
                    }
                    let mut buf = vec![0u8; length];
                    match self.device.read_at(offset, &mut buf) {
                        Ok(()) => {
                            send_simple_reply(s, 0, handle)?;
                            s.write_all(&buf)?;
                            s.flush()?;
                        }
                        Err(e) => send_simple_reply(s, e.nbd_errno(), handle)?,
                    }
                }
                NBD_CMD_WRITE => {
                    if length > MAX_IO_BYTES {
                        drain(s, length)?;
                        send_simple_reply(s, 22, handle)?;
                        continue;
                    }
                    let mut buf = vec![0u8; length];
                    s.read_exact(&mut buf)?;
                    if read_only {
                        send_simple_reply(s, Error::ReadOnly.nbd_errno(), handle)?;
                        continue;
                    }
                    if offset.checked_add(length as u64).is_none_or(|e| e > size) {
                        send_simple_reply(s, 22, handle)?;
                        continue;
                    }
                    match self.device.write_at(offset, &buf) {
                        Ok(()) => {
                            if flags & NBD_CMD_FLAG_FUA != 0 {
                                if let Err(e) = self.device.flush() {
                                    send_simple_reply(s, e.nbd_errno(), handle)?;
                                    continue;
                                }
                            }
                            send_simple_reply(s, 0, handle)?;
                        }
                        Err(e) => send_simple_reply(s, e.nbd_errno(), handle)?,
                    }
                }
                NBD_CMD_DISC => return Ok(()),
                NBD_CMD_FLUSH | NBD_CMD_CACHE => match self.device.flush() {
                    Ok(()) => send_simple_reply(s, 0, handle)?,
                    Err(e) => send_simple_reply(s, e.nbd_errno(), handle)?,
                },
                NBD_CMD_TRIM => {
                    if read_only {
                        send_simple_reply(s, Error::ReadOnly.nbd_errno(), handle)?;
                        continue;
                    }
                    if offset.checked_add(length as u64).is_none_or(|e| e > size) {
                        send_simple_reply(s, 22, handle)?;
                        continue;
                    }
                    match self.device.discard(offset, length as u64) {
                        Ok(()) => send_simple_reply(s, 0, handle)?,
                        Err(e) => send_simple_reply(s, e.nbd_errno(), handle)?,
                    }
                }
                NBD_CMD_WRITE_ZEROES => {
                    // Not advertised; report unsupported.
                    send_simple_reply(s, 95, handle)?;
                }
                _ => {
                    send_simple_reply(s, 95, handle)?;
                }
            }
        }
    }
}

fn is_disconnect(e: &Error) -> bool {
    match e {
        Error::Io(ioe) => matches!(
            ioe.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionAborted
        ),
        _ => false,
    }
}

/// Read exactly `buf.len()` bytes; returns `Ok(false)` on clean EOF at the
/// very first byte, `Err` on a partial read.
fn read_exact_or_eof<S: Read>(s: &mut S, buf: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buf.len() {
        match s.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated NBD message",
                ));
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn drain<S: Read>(s: &mut S, mut len: usize) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    while len > 0 {
        let n = len.min(buf.len());
        s.read_exact(&mut buf[..n])?;
        len -= n;
    }
    Ok(())
}

fn send_rep<S: Write>(s: &mut S, opt: u32, rep_type: u16, payload: &[u8]) -> io::Result<()> {
    s.write_all(&NBD_REP_MAGIC.to_be_bytes())?;
    s.write_all(&opt.to_be_bytes())?;
    s.write_all(&(rep_type as u32).to_be_bytes())?;
    s.write_all(&(payload.len() as u32).to_be_bytes())?;
    s.write_all(payload)?;
    s.flush()
}

fn send_simple_reply<S: Write>(s: &mut S, error: u32, handle: u64) -> io::Result<()> {
    s.write_all(&NBD_SIMPLE_REPLY_MAGIC.to_be_bytes())?;
    s.write_all(&error.to_be_bytes())?;
    s.write_all(&handle.to_be_bytes())?;
    s.flush()
}

/// Parse NBD_OPT_GO / NBD_OPT_INFO payload: name + list of requested info ids.
fn parse_info_request(data: &[u8]) -> std::result::Result<(String, Vec<u16>), ()> {
    if data.len() < 6 {
        return Err(());
    }
    let name_len = u32::from_be_bytes(data[0..4].try_into().unwrap()) as usize;
    if data.len() < 4 + name_len + 2 {
        return Err(());
    }
    let name = String::from_utf8_lossy(&data[4..4 + name_len]).into_owned();
    let pos = 4 + name_len;
    let nr_info = u16::from_be_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
    let mut infos = Vec::with_capacity(nr_info);
    let mut p = pos + 2;
    for _ in 0..nr_info {
        if p + 2 > data.len() {
            return Err(());
        }
        infos.push(u16::from_be_bytes(data[p..p + 2].try_into().unwrap()));
        p += 2;
    }
    Ok((name, infos))
}
