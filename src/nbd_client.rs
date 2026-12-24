//! Minimal fixed-newstyle NBD client exposed as a [`BlockDevice`].
//!
//! Connects to an NBD server (for example buse's own `buse nbd` server) and
//! performs synchronous read/write/flush/trim requests over one TCP stream.
//! The stream is serialized by a mutex; this is for portable block layering,
//! not parallel throughput.

use crate::block::{check_bounds, BlockDevice};
use crate::error::{Error, Result};
use crate::nbd::IoStream;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

const NBD_OPTS_MAGIC: u64 = 0x4948_4156_454f_5054; // "IHAVEOPT"
const NBD_REQUEST_MAGIC: u32 = 0x2560_9513;
const NBD_SIMPLE_REPLY_MAGIC: u32 = 0x6744_6698;
#[cfg(feature = "tls")]
const NBD_REP_MAGIC: u64 = 0x0003_e889_0455_65a9;

const NBD_FLAG_FIXED_NEWSTYLE: u16 = 1 << 0;
const NBD_FLAG_C_FIXED_NEWSTYLE: u32 = 1 << 0;
const NBD_FLAG_C_NO_ZEROES: u32 = 1 << 1;

const NBD_FLAG_HAS_FLAGS: u16 = 1 << 0;
const NBD_FLAG_READ_ONLY: u16 = 1 << 1;
const NBD_FLAG_SEND_FLUSH: u16 = 1 << 2;
const NBD_FLAG_SEND_FUA: u16 = 1 << 3;
const NBD_FLAG_SEND_TRIM: u16 = 1 << 5;

const NBD_OPT_EXPORT_NAME: u32 = 1;
#[cfg(feature = "tls")]
const NBD_OPT_STARTTLS: u32 = 5;
#[cfg(feature = "tls")]
const NBD_REP_ACK: u16 = 1;

const NBD_CMD_READ: u16 = 0;
const NBD_CMD_WRITE: u16 = 1;
const NBD_CMD_FLUSH: u16 = 3;
const NBD_CMD_TRIM: u16 = 4;
const NBD_CMD_FLAG_FUA: u16 = 1 << 0;

#[cfg(feature = "tls")]
type TlsClient = Option<crate::nbd_tls::ClientTls>;
#[cfg(not(feature = "tls"))]
type TlsClient = Option<()>;

struct State {
    stream: IoStream,
    size: u64,
    read_only: bool,
    transmission_flags: u16,
    next_handle: u64,
}

/// An NBD export exposed as a synchronous [`BlockDevice`].
pub struct NbdClient {
    state: Mutex<State>,
}

impl NbdClient {
    /// Connect to `host:port`, negotiate fixed newstyle with `NO_ZEROES`, and
    /// select `export`. `read_only` forces local write rejection even if the
    /// server advertises writable access.
    pub fn connect(host: &str, port: u16, export: &str, read_only: bool) -> Result<Self> {
        Self::connect_impl(host, port, export, read_only, TlsClient::default())
    }

    /// Connect over NBD TLS (`nbds://`). `ca` selects a PEM CA bundle;
    /// otherwise the platform trust store is used. `server_name` overrides
    /// the verified certificate name (defaults to `host`).
    pub fn connect_tls(
        host: &str,
        port: u16,
        export: &str,
        read_only: bool,
        ca: Option<&Path>,
        server_name: Option<&str>,
    ) -> Result<Self> {
        Self::connect_mtls(host, port, export, read_only, ca, server_name, None, None)
    }

    /// Connect over NBD TLS and optionally present a client certificate/key
    /// for mutual TLS. Both `client_cert` and `client_key` must be supplied
    /// together when mutual authentication is required.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_mtls(
        host: &str,
        port: u16,
        export: &str,
        read_only: bool,
        ca: Option<&Path>,
        server_name: Option<&str>,
        client_cert: Option<&Path>,
        client_key: Option<&Path>,
    ) -> Result<Self> {
        #[cfg(feature = "tls")]
        {
            let tls = crate::nbd_tls::ClientTls::new(
                ca,
                server_name.unwrap_or(host),
                client_cert,
                client_key,
            )?;
            Self::connect_impl(host, port, export, read_only, Some(tls))
        }
        #[cfg(not(feature = "tls"))]
        {
            let _ = (
                host,
                port,
                export,
                read_only,
                ca,
                server_name,
                client_cert,
                client_key,
            );
            Err(Error::unsupported(
                "nbd: TLS support requires the 'tls' feature",
            ))
        }
    }

    fn connect_impl(
        host: &str,
        port: u16,
        export: &str,
        read_only: bool,
        tls: TlsClient,
    ) -> Result<Self> {
        let tcp = TcpStream::connect((host, port))?;
        let _ = tcp.set_nodelay(true);
        let mut stream: IoStream = Box::new(tcp);

        let mut greeting = [0u8; 18];
        stream
            .read_exact(&mut greeting)
            .map_err(|e| Error::protocol(format!("nbd: reading server greeting: {e}")))?;
        if &greeting[0..8] != b"NBDMAGIC" || &greeting[8..16] != b"IHAVEOPT" {
            return Err(Error::protocol("nbd: invalid server greeting"));
        }
        let server_flags = u16::from_be_bytes(greeting[16..18].try_into().unwrap());
        if server_flags & NBD_FLAG_FIXED_NEWSTYLE == 0 {
            return Err(Error::protocol(
                "nbd: server does not support fixed-newstyle negotiation",
            ));
        }
        let client_flags = NBD_FLAG_C_FIXED_NEWSTYLE | NBD_FLAG_C_NO_ZEROES;
        stream.write_all(&client_flags.to_be_bytes())?;

        #[cfg(feature = "tls")]
        if let Some(tls) = tls {
            stream.write_all(&NBD_OPTS_MAGIC.to_be_bytes())?;
            stream.write_all(&NBD_OPT_STARTTLS.to_be_bytes())?;
            stream.write_all(&0u32.to_be_bytes())?;
            stream.flush()?;
            read_option_reply(&mut stream, NBD_OPT_STARTTLS)?;
            stream = tls.connect(stream)?;
        }
        #[cfg(not(feature = "tls"))]
        let _ = tls;

        stream.write_all(&NBD_OPTS_MAGIC.to_be_bytes())?;
        stream.write_all(&NBD_OPT_EXPORT_NAME.to_be_bytes())?;
        let name = export.as_bytes();
        stream.write_all(&(name.len() as u32).to_be_bytes())?;
        stream.write_all(name)?;
        stream.flush()?;

        // With NO_ZEROES negotiated, the export reply is size (8) + flags (2).
        let mut reply = [0u8; 10];
        stream
            .read_exact(&mut reply)
            .map_err(|e| Error::protocol(format!("nbd: selecting export '{export}': {e}")))?;
        let size = u64::from_be_bytes(reply[0..8].try_into().unwrap());
        let transmission_flags = u16::from_be_bytes(reply[8..10].try_into().unwrap());
        if transmission_flags & NBD_FLAG_HAS_FLAGS == 0 {
            return Err(Error::protocol(
                "nbd: server did not set transmission flags",
            ));
        }
        let read_only = read_only || transmission_flags & NBD_FLAG_READ_ONLY != 0;
        Ok(Self {
            state: Mutex::new(State {
                stream,
                size,
                read_only,
                transmission_flags,
                next_handle: 1,
            }),
        })
    }

    fn send_request(
        state: &mut State,
        flags: u16,
        command: u16,
        offset: u64,
        len: u32,
        payload: &[u8],
    ) -> Result<()> {
        let handle = state.next_handle;
        state.next_handle = state.next_handle.wrapping_add(1).max(1);
        let mut header = [0u8; 28];
        header[0..4].copy_from_slice(&NBD_REQUEST_MAGIC.to_be_bytes());
        header[4..6].copy_from_slice(&flags.to_be_bytes());
        header[6..8].copy_from_slice(&command.to_be_bytes());
        header[8..16].copy_from_slice(&handle.to_be_bytes());
        header[16..24].copy_from_slice(&offset.to_be_bytes());
        header[24..28].copy_from_slice(&len.to_be_bytes());
        state.stream.write_all(&header)?;
        if !payload.is_empty() {
            state.stream.write_all(payload)?;
        }
        state.stream.flush()?;

        let mut reply = [0u8; 16];
        state.stream.read_exact(&mut reply)?;
        let magic = u32::from_be_bytes(reply[0..4].try_into().unwrap());
        if magic != NBD_SIMPLE_REPLY_MAGIC {
            return Err(Error::protocol("nbd: invalid reply magic"));
        }
        let error = u32::from_be_bytes(reply[4..8].try_into().unwrap());
        let reply_handle = u64::from_be_bytes(reply[8..16].try_into().unwrap());
        if reply_handle != handle {
            return Err(Error::protocol("nbd: reply handle mismatch"));
        }
        if error != 0 {
            return Err(match error {
                30 => Error::ReadOnly,
                22 => Error::invalid("nbd: request rejected by server"),
                95 => Error::unsupported("nbd: operation unsupported by server"),
                other => Error::Io(std::io::Error::from_raw_os_error(other as i32)),
            });
        }
        Ok(())
    }
}

#[cfg(feature = "tls")]
fn read_option_reply(stream: &mut IoStream, expected_opt: u32) -> Result<()> {
    let mut header = [0u8; 20];
    stream
        .read_exact(&mut header)
        .map_err(|e| Error::protocol(format!("nbd: reading option reply: {e}")))?;
    if u64::from_be_bytes(header[0..8].try_into().unwrap()) != NBD_REP_MAGIC {
        return Err(Error::protocol("nbd: invalid option reply magic"));
    }
    let opt = u32::from_be_bytes(header[8..12].try_into().unwrap());
    let rep_type = u32::from_be_bytes(header[12..16].try_into().unwrap());
    let len = u32::from_be_bytes(header[16..20].try_into().unwrap()) as usize;
    if opt != expected_opt || len > 1024 * 1024 {
        return Err(Error::protocol("nbd: unexpected option reply"));
    }
    let mut payload = vec![0u8; len];
    if len != 0 {
        stream
            .read_exact(&mut payload)
            .map_err(|e| Error::protocol(format!("nbd: reading option reply payload: {e}")))?;
    }
    if rep_type != u32::from(NBD_REP_ACK) {
        let reason = String::from_utf8_lossy(&payload);
        return Err(Error::protocol(format!(
            "nbd: server rejected STARTTLS (reply {rep_type:#x}: {})",
            reason.trim()
        )));
    }
    Ok(())
}

impl BlockDevice for NbdClient {
    fn size(&self) -> u64 {
        self.state.lock().expect("nbd client state poisoned").size
    }

    fn read_only(&self) -> bool {
        self.state
            .lock()
            .expect("nbd client state poisoned")
            .read_only
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let mut state = self.state.lock().expect("nbd client state poisoned");
        check_bounds(state.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let len = u32::try_from(buf.len())
            .map_err(|_| Error::invalid("nbd: read length exceeds protocol maximum"))?;
        Self::send_request(&mut state, 0, NBD_CMD_READ, offset, len, &[])?;
        state.stream.read_exact(buf)?;
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        let mut state = self.state.lock().expect("nbd client state poisoned");
        if state.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(state.size, offset, buf.len() as u64)?;
        if buf.is_empty() {
            return Ok(());
        }
        let len = u32::try_from(buf.len())
            .map_err(|_| Error::invalid("nbd: write length exceeds protocol maximum"))?;
        let flags = if state.transmission_flags & NBD_FLAG_SEND_FUA != 0 {
            NBD_CMD_FLAG_FUA
        } else {
            0
        };
        Self::send_request(&mut state, flags, NBD_CMD_WRITE, offset, len, buf)
    }

    fn flush(&self) -> Result<()> {
        let mut state = self.state.lock().expect("nbd client state poisoned");
        if state.transmission_flags & NBD_FLAG_SEND_FLUSH == 0 {
            return Ok(());
        }
        Self::send_request(&mut state, 0, NBD_CMD_FLUSH, 0, 0, &[])
    }

    fn discard(&self, offset: u64, len: u64) -> Result<()> {
        let mut state = self.state.lock().expect("nbd client state poisoned");
        if state.read_only {
            return Err(Error::ReadOnly);
        }
        check_bounds(state.size, offset, len)?;
        if len == 0 || state.transmission_flags & NBD_FLAG_SEND_TRIM == 0 {
            return Ok(());
        }
        let len = u32::try_from(len)
            .map_err(|_| Error::invalid("nbd: trim length exceeds protocol maximum"))?;
        Self::send_request(&mut state, 0, NBD_CMD_TRIM, offset, len, &[])
    }
}
