use core::fmt;

#[derive(Debug)]
pub enum NetworkingError {
    Io(std::io::Error),
    Config(String),
    Connect(String),
    Protocol(protocol::ProtocolError),
    Stream(String),
    Relay(String),
}

impl fmt::Display for NetworkingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetworkingError::Io(e) => write!(f, "io error: {e}"),
            NetworkingError::Config(s) => write!(f, "config error: {s}"),
            NetworkingError::Connect(s) => write!(f, "connect error: {s}"),
            NetworkingError::Protocol(e) => write!(f, "protocol error: {e}"),
            NetworkingError::Stream(s) => write!(f, "stream error: {s}"),
            NetworkingError::Relay(s) => write!(f, "relay error: {s}"),
        }
    }
}

impl std::error::Error for NetworkingError {}

impl From<std::io::Error> for NetworkingError {
    fn from(e: std::io::Error) -> Self {
        NetworkingError::Io(e)
    }
}

impl From<protocol::ProtocolError> for NetworkingError {
    fn from(e: protocol::ProtocolError) -> Self {
        NetworkingError::Protocol(e)
    }
}
