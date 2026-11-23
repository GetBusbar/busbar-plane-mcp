// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::ir::{
    ChoiceMode, ContextMode, Decimal, Identifier, Integer, MessageContent, ModelHint,
    ModelPreferences, Object, Role, Sampling, SamplingBlock, SamplingBlockKind, SamplingMessage,
    SamplingTool, TaskMetadata, ToolChoice, ToolResult, ToolUse,
};

/// Codecs for object fields. Each revision uses these for both nested asks and request params.
trait Decode<'a>: Sized {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error>;
}
trait Encode {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error>;
}
struct Field<'r, T>(&'r T);
impl<T: Encode> Serialize for Field<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.encode(serializer)
    }
}

fn required<'a, T: Decode<'a>>(object: Json<'a>, key: &'static str) -> Result<T, Error> {
    T::decode(object.member(key).ok_or(Error(key))?, key)
}
fn optional<'a, T: Decode<'a>>(object: Json<'a>, key: &'static str) -> Result<Option<T>, Error> {
    object
        .member(key)
        .map(|value| T::decode(value, key))
        .transpose()
}

macro_rules! scalar {
    ($ty:ty, $encoded:ty, $read:expr) => {
        impl<'a> Decode<'a> for $ty {
            fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
                ($read)(value).ok_or(Error(path))
            }
        }
        impl Encode for $encoded {
            fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.serialize(serializer)
            }
        }
    };
}
scalar!(Cow<'a, str>, Cow<'_, str>, Json::text);
scalar!(Json<'a>, Json<'_>, Some);
scalar!(bool, bool, |v: Json<'_>| match v.bytes() {
    b"true" => Some(true),
    b"false" => Some(false),
    _ => None,
});

macro_rules! borrowed_field {
    ($ty:ident, $matches:expr) => {
        impl<'a> Decode<'a> for $ty<'a> {
            fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
                ($matches)(value.bytes())
                    .then_some(Self(value))
                    .ok_or(Error(path))
            }
        }
        impl Encode for $ty<'_> {
            fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                self.json().serialize(serializer)
            }
        }
    };
}
borrowed_field!(Object, |v: &[u8]| v.starts_with(b"{"));
borrowed_field!(Decimal, |v: &[u8]| matches!(
    v.first(),
    Some(b'-' | b'0'..=b'9')
));
borrowed_field!(Integer, |v: &[u8]| v
    .strip_prefix(b"-")
    .unwrap_or(v)
    .iter()
    .all(u8::is_ascii_digit));
impl<'a> Decode<'a> for Identifier<'a> {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
        Self::from_json(value).ok_or(Error(path))
    }
}
impl Encode for Identifier<'_> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.json().serialize(serializer)
    }
}

impl<'a, T: Decode<'a>> Decode<'a> for Vec<T> {
    fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
        let mut items = Vec::new();
        let mut status = Ok(());
        if !value.elements(|v| {
            if status.is_ok() {
                status = T::decode(v, path).map(|item| items.push(item));
            }
        }) {
            return Err(Error(path));
        }
        status.map(|()| items)
    }
}
impl<T: Encode> Encode for Vec<T> {
    fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter().map(Field))
    }
}

macro_rules! words {
    ($ty:ident { $($variant:ident => $word:literal),+ }) => {
        impl<'a> Decode<'a> for $ty {
            fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
                match value.text().as_deref() {
                    $(Some($word) => Ok(Self::$variant),)+
                    _ => Err(Error(path)),
                }
            }
        }
        impl Encode for $ty {
            fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(match self { $(Self::$variant => $word,)+ })
            }
        }
    }
}
words!(Role {User => "user", Assistant => "assistant"});
words!(ContextMode {None => "none", ThisServer => "thisServer", AllServers => "allServers"});
words!(ChoiceMode {Auto => "auto", None => "none", Required => "required"});

/// Emit into an already open map so envelope metadata has a single owner.
trait Entries {
    fn entries<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error>;
}
fn write_extensions<M: SerializeMap>(map: &mut M, ext: &Extensions<'_>) -> Result<(), M::Error> {
    for (key, value) in ext {
        map.serialize_entry(key, value)?;
    }
    Ok(())
}
macro_rules! record {
    ($ty:ident { $($member:ident $presence:ident $key:literal,)* }) => {
        impl<'a> Decode<'a> for $ty<'a> {
            fn decode(value: Json<'a>, path: &'static str) -> Result<Self, Error> {
                object(value, path)?;
                Ok(Self {
                    $($member: $presence(value, $key)?,)*
                    extensions: extensions(value, &[$($key),*]),
                })
            }
        }
        impl Entries for $ty<'_> {
            fn entries<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
                write_extensions(map, &self.extensions)?;
                $(record!(@field map self $member $presence $key);)*
                Ok(())
            }
        }
        impl Encode for $ty<'_> {
            fn encode<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut map = serializer.serialize_map(None)?;
                self.entries(&mut map)?;
                map.end()
            }
        }
    };
    (@field $map:ident $this:ident $member:ident required $key:literal) => {
        $map.serialize_entry($key, &Field(&$this.$member))?
    };
    (@field $map:ident $this:ident $member:ident optional $key:literal) => {
        if let Some(value) = &$this.$member { $map.serialize_entry($key, &Field(value))?; }
    };
}
