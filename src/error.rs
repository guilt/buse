use std::fmt;
use std::io;

/// Errors returned by buse.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    InvalidArgument(String),
    Unsupported(String),
    ReadOnly,
    Protocol(String),
}

impl Error {
    pub fn invalid<S: Into<String>>(msg: S) -> Self {
        Error::InvalidArgument(msg.into())
    }

    pub fn unsupported<S: Into<String>>(msg: S) -> Self {
        Error::Unsupported(msg.into())
    }

    pub fn protocol<S: Into<String>>(msg: S) -> Self {
        Error::Protocol(msg.into())
    }

    /// Map to an NBD / errno-style status code.
    pub fn nbd_errno(&self) -> u32 {
        const EIO: u32 = 5;
        const EINVAL: u32 = 22;
        const EROFS: u32 = 30;
        const ENOTSUP: u32 = 95;

        match self {
            Error::Io(_) => EIO,
            Error::InvalidArgument(_) => EINVAL,
            Error::Unsupported(_) => ENOTSUP,
            Error::ReadOnly => EROFS,
            Error::Protocol(_) => EINVAL,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            Error::Unsupported(m) => write!(f, "unsupported: {m}"),
            Error::ReadOnly => write!(f, "device is read-only"),
            Error::Protocol(m) => write!(f, "protocol error: {m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
