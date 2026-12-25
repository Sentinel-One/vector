use std::fmt;

/// Whether components may use the local host: its files, processes and Unix sockets.
///
/// Set only by the `--enable-local` start option, never from config: in a hosted deployment the
/// pipeline config is not trusted, and these components would let it read host files or run
/// commands.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LocalAccess {
    #[default]
    Disabled,
    Enabled,
}

impl LocalAccess {
    pub const fn from_flag(enabled: bool) -> Self {
        if enabled {
            Self::Enabled
        } else {
            Self::Disabled
        }
    }

    /// Refuses `what` (e.g. "`file` source") unless local access is enabled.
    pub fn require(self, what: impl fmt::Display) -> Result<(), LocalAccessDenied> {
        match self {
            Self::Enabled => Ok(()),
            Self::Disabled => Err(LocalAccessDenied(what.to_string())),
        }
    }
}

#[derive(Debug)]
pub struct LocalAccessDenied(String);

impl fmt::Display for LocalAccessDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} needs local access", self.0)
    }
}

impl std::error::Error for LocalAccessDenied {}
