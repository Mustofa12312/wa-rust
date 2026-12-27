use crate::error::BinaryError;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub const DEFAULT_USER_SERVER: &str = "s.whatsapp.net";
pub const GROUP_SERVER: &str = "g.us";
pub const LID_SERVER: &str = "lid";
pub const BROADCAST_SERVER: &str = "broadcast";
pub const NEWSLETTER_SERVER: &str = "newsletter";

/// Represents a WhatsApp Jabber ID (`[user][:device]@[server]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Jid {
    pub user: String,
    pub agent: u8,
    pub device: u16,
    pub server: String,
    pub integrator: u16,
}

impl Jid {
    pub fn new(user: impl Into<String>, server: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            agent: 0,
            device: 0,
            server: server.into(),
            integrator: 0,
        }
    }

    pub fn with_device(
        user: impl Into<String>,
        agent: u8,
        device: u16,
        server: impl Into<String>,
    ) -> Self {
        Self {
            user: user.into(),
            agent,
            device,
            server: server.into(),
            integrator: 0,
        }
    }

    pub fn user(phone: impl Into<String>) -> Self {
        Self::new(phone, DEFAULT_USER_SERVER)
    }

    pub fn group(id: impl Into<String>) -> Self {
        Self::new(id, GROUP_SERVER)
    }

    pub fn server_only(server: impl Into<String>) -> Self {
        Self::new("", server)
    }

    pub fn is_empty(&self) -> bool {
        self.user.is_empty() && self.server.is_empty()
    }

    pub fn is_group(&self) -> bool {
        self.server == GROUP_SERVER
    }

    pub fn is_user(&self) -> bool {
        self.server == DEFAULT_USER_SERVER || self.server == LID_SERVER
    }

    pub fn is_ad(&self) -> bool {
        self.device > 0 || self.agent > 0 || self.server == LID_SERVER
    }

    /// Returns the bare JID without device/agent suffix (e.g. `628123@s.whatsapp.net`).
    pub fn to_bare(&self) -> Self {
        Self {
            user: self.user.clone(),
            agent: 0,
            device: 0,
            server: self.server.clone(),
            integrator: 0,
        }
    }

    /// Canonical bare string identifier suitable for SQLite foreign keys.
    pub fn bare_string(&self) -> String {
        if self.user.is_empty() {
            self.server.clone()
        } else {
            format!("{}@{}", self.user, self.server)
        }
    }
}

impl fmt::Display for Jid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.user.is_empty() {
            return write!(f, "{}", self.server);
        }
        write!(f, "{}", self.user)?;
        if self.agent > 0 {
            write!(f, ".{}", self.agent)?;
        }
        if self.device > 0 {
            write!(f, ":{}", self.device)?;
        }
        write!(f, "@{}", self.server)
    }
}

impl FromStr for Jid {
    type Err = BinaryError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(BinaryError::InvalidJid("empty JID".to_string()));
        }
        let Some((left, server)) = s.split_once('@') else {
            return Ok(Self::server_only(s));
        };
        if server.is_empty() {
            return Err(BinaryError::InvalidJid(s.to_string()));
        }
        if left.is_empty() {
            return Ok(Self::server_only(server));
        }

        let (user_agent, device) = match left.split_once(':') {
            Some((ua, dev_str)) => {
                let dev = dev_str
                    .parse::<u16>()
                    .map_err(|_| BinaryError::InvalidJid(s.to_string()))?;
                (ua, dev)
            }
            None => (left, 0),
        };

        let (user, agent) = match user_agent.split_once('.') {
            Some((u, ag_str)) => {
                let ag = ag_str
                    .parse::<u8>()
                    .map_err(|_| BinaryError::InvalidJid(s.to_string()))?;
                (u.to_string(), ag)
            }
            None => (user_agent.to_string(), 0),
        };

        Ok(Self {
            user,
            agent,
            device,
            server: server.to_string(),
            integrator: 0,
        })
    }
}
