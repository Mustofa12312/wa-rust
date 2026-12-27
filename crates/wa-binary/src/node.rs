use crate::jid::Jid;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Attribute value in a Binary XML Node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttrValue {
    Str(String),
    Jid(Jid),
}

impl AttrValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            Self::Jid(_) => None,
        }
    }

    pub fn as_jid(&self) -> Option<&Jid> {
        match self {
            Self::Jid(j) => Some(j),
            Self::Str(_) => None,
        }
    }

    pub fn to_string_lossy(&self) -> String {
        match self {
            Self::Str(s) => s.clone(),
            Self::Jid(j) => j.to_string(),
        }
    }
}

impl From<&str> for AttrValue {
    fn from(s: &str) -> Self {
        Self::Str(s.to_string())
    }
}

impl From<String> for AttrValue {
    fn from(s: String) -> Self {
        Self::Str(s)
    }
}

impl From<Jid> for AttrValue {
    fn from(j: Jid) -> Self {
        Self::Jid(j)
    }
}

/// Content carried inside a Binary XML Node.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NodeContent {
    #[default]
    Empty,
    Nodes(Vec<Node>),
    Bytes(Bytes),
    Str(String),
}

/// Binary XML stanza node (`<tag attr="val">content</tag>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub tag: String,
    pub attrs: BTreeMap<String, AttrValue>,
    pub content: NodeContent,
}

impl Node {
    pub fn new(tag: impl Into<String>) -> Self {
        Self {
            tag: tag.into(),
            attrs: BTreeMap::new(),
            content: NodeContent::Empty,
        }
    }

    pub fn attr(mut self, key: impl Into<String>, val: impl Into<AttrValue>) -> Self {
        self.attrs.insert(key.into(), val.into());
        self
    }

    pub fn attr_jid(mut self, key: impl Into<String>, jid: Jid) -> Self {
        self.attrs.insert(key.into(), AttrValue::Jid(jid));
        self
    }

    pub fn children(mut self, children: Vec<Node>) -> Self {
        self.content = if children.is_empty() {
            NodeContent::Empty
        } else {
            NodeContent::Nodes(children)
        };
        self
    }

    pub fn bytes(mut self, data: impl Into<Bytes>) -> Self {
        self.content = NodeContent::Bytes(data.into());
        self
    }

    pub fn text(mut self, s: impl Into<String>) -> Self {
        self.content = NodeContent::Str(s.into());
        self
    }

    pub fn get_attr(&self, key: &str) -> Option<&AttrValue> {
        self.attrs.get(key)
    }

    pub fn get_attr_str(&self, key: &str) -> Option<String> {
        self.attrs.get(key).map(|v| v.to_string_lossy())
    }

    pub fn get_attr_jid(&self, key: &str) -> Option<Jid> {
        match self.attrs.get(key)? {
            AttrValue::Jid(j) => Some(j.clone()),
            AttrValue::Str(s) => s.parse().ok(),
        }
    }

    pub fn children_nodes(&self) -> &[Node] {
        match &self.content {
            NodeContent::Nodes(nodes) => nodes.as_slice(),
            _ => &[],
        }
    }

    pub fn find_child(&self, tag: &str) -> Option<&Node> {
        self.children_nodes().iter().find(|n| n.tag == tag)
    }

    pub fn content_bytes(&self) -> Option<&[u8]> {
        match &self.content {
            NodeContent::Bytes(b) => Some(b.as_ref()),
            NodeContent::Str(s) => Some(s.as_bytes()),
            _ => None,
        }
    }

    pub fn content_str(&self) -> Option<std::borrow::Cow<'_, str>> {
        match &self.content {
            NodeContent::Str(s) => Some(std::borrow::Cow::Borrowed(s.as_str())),
            NodeContent::Bytes(b) => std::str::from_utf8(b).ok().map(std::borrow::Cow::Borrowed),
            _ => None,
        }
    }
}
