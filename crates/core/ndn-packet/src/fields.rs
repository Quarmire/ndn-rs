//! The fields of a local record: TLVs of one-octet types that mean something in their record
//! only, so that none is registered. They come in the order the record gives. Of the types a
//! reader doesn't know it passes over the even ones, and an odd one is of a newer version.

use alloc::format;
use alloc::string::String;
use alloc::vec::{IntoIter, Vec};
use core::fmt;
use core::iter::Peekable;
use core::ops::RangeInclusive;

use bytes::Bytes;
use ndn_tlv::{TlvReader, TlvWriter};

use crate::Name;

/// Why the fields of a record can't be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldError {
    /// They break the record's shape.
    Shape(String),
    /// A field of this type matters, and is not known here.
    Unknown(u64),
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Shape(why) => f.write_str(why),
            Self::Unknown(typ) => write!(f, "type {typ:#04x} is of a newer version"),
        }
    }
}

impl core::error::Error for FieldError {}

/// `value` as exactly `N` octets.
pub fn array<const N: usize>(typ: u64, value: &[u8]) -> Result<[u8; N], FieldError> {
    let n = value.len();
    value
        .try_into()
        .map_err(|_| FieldError::Shape(format!("field {typ:#04x} has {n} octets, not {N}")))
}

/// `value` as one Name TLV, written in the one way there is.
pub fn read_name(typ: u64, value: Bytes) -> Result<Name, FieldError> {
    let name = Name::decode_from_tlv(value.clone()).ok();
    name.filter(|n| n.encode_to_tlv() == value)
        .ok_or_else(|| FieldError::Shape(format!("field {typ:#04x} is not one Name")))
}

pub fn write_name(w: &mut TlvWriter, typ: u64, name: &Name) {
    w.write_tlv(typ, &name.encode_to_tlv());
}

pub fn write_names<'a>(w: &mut TlvWriter, typ: u64, of: impl IntoIterator<Item = &'a Name>) {
    of.into_iter().for_each(|x| write_name(w, typ, x));
}

pub fn write_number(w: &mut TlvWriter, typ: u64, n: u64) {
    w.write_tlv(typ, &n.to_be_bytes());
}

/// An empty field if `set`, else none.
pub fn write_flag(w: &mut TlvWriter, typ: u64, set: bool) {
    if set {
        w.write_tlv(typ, &[]);
    }
}

/// The fields of a record that are to be read, in their order.
#[derive(Debug)]
pub struct Fields(Peekable<IntoIter<(u64, Bytes)>>);

impl Fields {
    pub fn read(record: Bytes) -> Result<Fields, FieldError> {
        let mut r = TlvReader::new(record);
        let mut all = Vec::new();
        while !r.is_empty() {
            let (typ, v) = r.read_tlv().map_err(|e| {
                FieldError::Shape(format!("no TLV where a field should be ({e:?})"))
            })?;
            if typ & 1 == 1 {
                all.push((typ, v));
            }
        }
        Ok(Fields(all.into_iter().peekable()))
    }

    /// The next field, whatever its type.
    pub fn any(&mut self) -> Option<(u64, Bytes)> {
        self.0.next()
    }

    /// The next field if it is of type `typ`.
    pub fn maybe(&mut self, typ: u64) -> Option<Bytes> {
        self.0.next_if(|f| f.0 == typ).map(|f| f.1)
    }

    pub fn one(&mut self, typ: u64) -> Result<Bytes, FieldError> {
        self.maybe(typ).ok_or_else(|| misplaced(typ))
    }

    /// Whether the empty field `typ` is there.
    pub fn flag(&mut self, typ: u64) -> Result<bool, FieldError> {
        match self.maybe(typ) {
            Some(v) => array::<0>(typ, &v).map(|_| true),
            None => Ok(false),
        }
    }

    pub fn array<const N: usize>(&mut self, typ: u64) -> Result<[u8; N], FieldError> {
        array(typ, &self.one(typ)?)
    }

    pub fn number(&mut self, typ: u64) -> Result<u64, FieldError> {
        self.array(typ).map(u64::from_be_bytes)
    }

    pub fn name(&mut self, typ: u64) -> Result<Name, FieldError> {
        read_name(typ, self.one(typ)?)
    }

    /// Every field of type `typ` that follows here.
    pub fn names<C: FromIterator<Name>>(&mut self, typ: u64) -> Result<C, FieldError> {
        core::iter::from_fn(|| self.maybe(typ))
            .map(|v| read_name(typ, v))
            .collect()
    }

    /// Whether no field is left.
    pub fn is_over(&mut self) -> bool {
        self.0.peek().is_none()
    }

    /// Nothing is left. `known`: the types of this record.
    pub fn end(&mut self, known: RangeInclusive<u64>) -> Result<(), FieldError> {
        match self.0.peek() {
            None => Ok(()),
            Some((typ, _)) if known.contains(typ) => Err(misplaced(*typ)),
            Some((typ, _)) => Err(FieldError::Unknown(*typ)),
        }
    }
}

fn misplaced(typ: u64) -> FieldError {
    FieldError::Shape(format!("field {typ:#04x} is not where it should be"))
}
