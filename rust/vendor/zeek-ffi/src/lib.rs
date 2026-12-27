//! Types for working with the Zeek C++ API.

#![allow(dead_code)]

use std::borrow::Cow;

mod error;
mod event;
pub mod opaque;
pub mod types;
mod val;
mod zval;

pub use opaque::Opaque;
use opaque::release_handle as release_opaque_handle;
pub use val::ValInterface;

#[cfg(feature = "proptest")]
pub use val::arbitrary_val;

use core::str;
use cxx::{CxxVector, UniquePtr};
use std::{
    cell::RefCell,
    collections::HashMap,
    ffi::{CStr, CString},
    io::Write,
    net::IpAddr,
    pin::Pin,
};

pub use crate::{
    error::Error,
    event::Event,
    val::{Addr, Subnet, Val, ZeekType},
    zval::TypedZVal,
};
pub use cxx;

/// Byte buffer that maps to a Zeek `string`. Borrowed on input, owned on output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bytes<'a>(pub Cow<'a, [u8]>);

impl std::ops::Deref for Bytes<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for Bytes<'_> {
    fn from(v: Vec<u8>) -> Self {
        Self(Cow::Owned(v))
    }
}
pub use ipnetwork::{IpNetwork, Ipv4Network, Ipv6Network};
pub use time::{Duration, OffsetDateTime};

type Result<T> = std::result::Result<T, Error>;

/// Raw types exposed from Zeek's C++ API.
pub mod zeek {
    pub use crate::ffi::{
        AddrVal, Args, EnumType, EnumVal, EnumValPtr, EventMetadataDescriptor, ListVal, PatternVal,
        PortVal, RE_Matcher, RecordType, RecordVal, StringVal, SubNetVal, TableType, TableTypePtr,
        TableVal, Type, TypeList, TypeListPtr, TypePtr, TypeTag, Val, ValPtr, VectorType,
        VectorVal, ZVal, base_type, make_vector_type,
    };

    pub mod analyzer {
        pub use crate::ffi::Analyzer;
    }

    pub mod cluster {
        pub use crate::ffi::Event;
    }

    pub mod detail {
        pub use crate::ffi::{Frame, MetadataEntry};
    }

    pub mod id {
        pub use crate::ffi::zeek_id_find_type as find_type;
        pub use crate::ffi::zeek_id_find_val as find_val;
    }
}

/// Helper types for working with C++ API types.
pub mod support {
    pub use crate::{
        ByteBufferWriter, event_registry_lookup_event_arg_type, event_registry_lookup_metadata,
        ffi::{
            ByteBuffer, PluginWrapper, TableEntry, TableIterator, TypePtr, TypePtrVector,
            TypedZVal, ValBuilder, ValPtrVector, analyzer_confirm, analyzer_conn_val,
            analyzer_enqueue_conn_event, event_handler_exists, event_make,
            event_make_with_metadata, event_name, val_manager_port, zeek_id_find_type,
        },
    };
}

pub struct AnalyzerHandle<'a>(Pin<&'a mut ffi::Analyzer>);

impl<'a> AnalyzerHandle<'a> {
    #[must_use]
    pub fn new(analyzer: Pin<&'a mut ffi::Analyzer>) -> Self {
        Self(analyzer)
    }

    pub fn enqueue_conn_event(&mut self, event_name: &str, args: UniquePtr<ffi::ValPtrVector>) {
        ffi::analyzer_enqueue_conn_event(self.0.as_mut(), event_name, args);
    }

    pub fn conn_val(&mut self) -> UniquePtr<ffi::ValPtr> {
        ffi::analyzer_conn_val(self.0.as_mut())
    }

    pub fn confirm(&mut self) {
        ffi::analyzer_confirm(self.0.as_mut());
    }

    pub fn weird(&mut self, name: &str, addl: &str) {
        ffi::analyzer_weird(self.0.as_mut(), name, addl);
    }

    pub fn limit_reached_weird(&mut self, name: &str, limit: usize, limit_max: usize) {
        ffi::analyzer_limit_reached_weird(self.0.as_mut(), name, limit, limit_max);
    }

    pub fn violation(&mut self, reason: &str) {
        ffi::analyzer_violation(self.0.as_mut(), reason);
    }
}

#[allow(
    clippy::missing_safety_doc,
    clippy::missing_errors_doc,
    clippy::elidable_lifetime_names
)]
#[cxx::bridge]
mod ffi {
    // Make these enums usable across language boundaries. Consistency is checked by `cxx`.
    #[derive(Debug)]
    enum TypeTag {
        TYPE_VOID,
        TYPE_BOOL,
        TYPE_INT,
        TYPE_COUNT,
        TYPE_DOUBLE,
        TYPE_TIME,
        TYPE_INTERVAL,
        TYPE_STRING,
        TYPE_PATTERN,
        TYPE_ENUM,
        TYPE_PORT,
        TYPE_ADDR,
        TYPE_SUBNET,
        TYPE_ANY,
        TYPE_TABLE,
        TYPE_RECORD,
        TYPE_LIST,
        TYPE_FUNC,
        TYPE_FILE,
        TYPE_VECTOR,
        TYPE_OPAQUE,
        TYPE_TYPE,
        TYPE_ERROR,
    }

    #[derive(Debug)]
    enum TransportProto {
        TRANSPORT_UNKNOWN,
        TRANSPORT_TCP,
        TRANSPORT_UDP,
        TRANSPORT_ICMP,
    }

    struct Addr {
        len: u8,
        bytes: [u8; 16],
    }

    struct Subnet {
        prefix: Addr,
        width: isize,
    }

    /// Wrapper around a `ZVal` and its type.
    struct TypedZVal {
        val: *const ZVal,
        type_: *const Type,
    }

    #[namespace = "::zeek"]
    unsafe extern "C++" {
        include!("zeek/Type.h");
        type TypeTag;

        include!("interop.h");

        include!("zeek/Val.h");
        type Val;

        fn AsBool(self: &Val) -> bool;
        fn AsCount(self: &Val) -> u64;
        fn AsInt(self: &Val) -> i64;
        fn AsDouble(self: &Val) -> f64;
        fn AsStringVal(self: &Val) -> *const StringVal;
        fn AsInterval(self: &Val) -> f64;
        fn AsTime(self: &Val) -> f64;
        fn AsPortVal(self: &Val) -> *const PortVal;
        fn AsAddrVal(self: &Val) -> *const AddrVal;
        fn AsSubNetVal(self: &Val) -> *const SubNetVal;
        fn AsVectorVal(self: &Val) -> *const VectorVal;
        fn AsTableVal(self: &Val) -> *const TableVal;
        fn AsPatternVal(self: &Val) -> *const PatternVal;
        fn AsEnumVal(self: &Val) -> *const EnumVal;
        fn AsRecordVal(self: &Val) -> *const RecordVal;
        fn AsListVal(self: &Val) -> *const ListVal;
        fn GetType(self: &Val) -> &TypePtr;

        type AddrVal;
        type EnumVal;
        type EnumValPtr;
        type SubNetVal;
        type TableTypePtr;
        type TableVal;
        type TypeListPtr;
        type TypePtr;
        type ValPtr;

        fn get(self: &ValPtr) -> *mut Val;
        fn get(self: &TypeListPtr) -> *mut TypeList;
        fn get(self: &TypePtr) -> *mut Type;

        type EnumType;
        fn GetName(self: &EnumType) -> &CxxString;
        fn Lookup(self: &EnumType, value: i64) -> *const c_char;
        #[cxx_name = "Lookup"]
        fn LookupName(self: &EnumType, fullname: &CxxString) -> i64;

        type StringVal;
        fn Bytes(self: &StringVal) -> *const u8;
        fn Len(self: &StringVal) -> i32;

        type PortVal;
        fn Port(self: &PortVal) -> u32;
        fn PortType(self: &PortVal) -> TransportProto;

        type VectorVal;
        fn Size(self: &VectorVal) -> u32;

        type ListVal;
        fn Length(self: &ListVal) -> i32;
        fn Idx(self: &ListVal, i: usize) -> &ValPtr;

        type RecordType;
        unsafe fn GetFieldType(self: &RecordType, field_index: i32) -> &TypePtr;
        unsafe fn FieldOffset(self: &RecordType, field_name: *const c_char) -> i32;
        fn GetName(self: &RecordType) -> &CxxString;

        fn NumFields(self: &RecordType) -> i32;
        fn FieldName(self: &RecordType, i: i32) -> *const c_char;

        type VectorType;
        fn Yield(self: &VectorType) -> &TypePtr;

        type TypeList;
        fn GetTypes(self: &TypeList) -> &CxxVector<TypePtr>;

        type TableType;
        fn GetIndices(self: &TableType) -> &TypeListPtr;
        fn GetIndexTypes(self: &TableType) -> &CxxVector<TypePtr>;
        fn Yield(self: &TableType) -> &TypePtr;

        type PatternVal;
        fn AsPattern(self: &PatternVal) -> *const RE_Matcher;

        include!("zeek/RE.h");
        type RE_Matcher;
        fn PatternText(self: &RE_Matcher) -> *const c_char;
        fn AnywherePatternText(self: &RE_Matcher) -> *const c_char;

        type RecordVal;
        fn GetType(self: &RecordVal) -> &TypePtr;

        type Type;
        fn AsVectorType(self: &Type) -> *const VectorType;
        fn AsEnumType(self: &Type) -> *const EnumType;
        fn AsTypeList(self: &Type) -> *const TypeList;
        fn AsTableType(self: &Type) -> *const TableType;
        fn AsRecordType(self: &Type) -> *const RecordType;
        fn Tag(self: &Type) -> TypeTag;
        fn IsSet(self: &Type) -> bool;

        type Args;
        fn at(self: &Args, idx: usize) -> &ValPtr;
        fn size(self: &Args) -> usize;

        type EventMetadataDescriptor;
        fn IdVal(self: &EventMetadataDescriptor) -> &EnumValPtr;
        fn Type(self: &EventMetadataDescriptor) -> &TypePtr;

        include!("zeek/ZVal.h");
        type ZVal;
        fn AsInt(self: &ZVal) -> i64;
        fn AsCount(self: &ZVal) -> u64;
        fn AsDouble(self: &ZVal) -> f64;
        fn AsString(self: &ZVal) -> *mut StringVal;
        fn AsAddr(self: &ZVal) -> *mut AddrVal;
        fn AsSubNet(self: &ZVal) -> *mut SubNetVal;
        fn AsVector(self: &ZVal) -> *mut VectorVal;
        fn AsPattern(self: &ZVal) -> *mut PatternVal;
        fn AsTable(self: &ZVal) -> *mut TableVal;
        fn AsRecord(self: &ZVal) -> *mut RecordVal;
        fn AsList(self: &ZVal) -> *mut ListVal;
        fn AsAny(self: &ZVal) -> *mut Val;

        #[must_use]
        fn base_type(tag: TypeTag) -> &'static TypePtr;
    }

    #[namespace = "::zeek::analyzer"]
    unsafe extern "C++" {
        include!("zeek/analyzer/Analyzer.h");
        type Analyzer;
    }

    #[namespace = "::zeek::cluster"]
    unsafe extern "C++" {
        include!("zeek/cluster/Event.h");
        type Event;
        fn Args(self: &Event) -> &Args;
        fn Metadata(self: &Event) -> *const CxxVector<MetadataEntry>;
    }

    #[namespace = "::zeek::detail"]
    unsafe extern "C++" {
        type MetadataEntry;
        fn Id(self: &MetadataEntry) -> u64;
        fn Val(self: &MetadataEntry) -> &ValPtr;
    }

    #[namespace = "::zeek::detail"]
    unsafe extern "C++" {
        type Frame;
    }

    #[namespace = "::zeek::plugin"]
    unsafe extern "C++" {
        include!("zeek/plugin/Plugin.h");
        type Plugin;

        type Configuration;
    }

    #[namespace = "::support"]
    unsafe extern "C++" {
        include!("plugin.h");

        type PluginWrapper;
        #[Self = "PluginWrapper"]
        #[rust_name = "new"]
        #[must_use]
        fn make(name: &str, description: &str) -> UniquePtr<PluginWrapper>;
        fn with_init_pre_execution(self: Pin<&mut PluginWrapper>, hook: fn());

        fn add_bif_item_function(
            self: Pin<&mut PluginWrapper>,
            name: &str,
            callback: fn(frame: Pin<&mut Frame>, args: &Args) -> UniquePtr<ValPtr>,
        );
    }

    unsafe extern "C++" {
        type TransportProto;
    }

    #[namespace = "::support"]
    unsafe extern "C++" {
        /// Adaptor for working with `zeek::byte_buffer`.
        ///
        /// We need this since `zeek::byte_buffer` is a `std::vector<std::byte` and `std::byte`
        /// does not map onto `u8`. Wrapping the type helps avoid running into issues with strict
        /// aliasing.
        type ByteBuffer;
        fn byte_buffer_append(vec: Pin<&mut ByteBuffer>, data: &[u8]);

        type ValPtrVector;
        #[Self = "ValPtrVector"]
        #[must_use]
        fn make(initial_capacity: usize) -> UniquePtr<ValPtrVector>;
        fn push(self: Pin<&mut ValPtrVector>, val: UniquePtr<ValPtr>);

        type TypePtrVector;
        #[Self = "TypePtrVector"]
        #[must_use]
        fn make(initial_capacity: usize) -> UniquePtr<TypePtrVector>;
        fn push(self: Pin<&mut TypePtrVector>, val: UniquePtr<TypePtr>);

        type TableIterator<'a>;
        fn next<'a>(self: &TableIterator<'a>) -> UniquePtr<TableEntry<'a>>;

        type TableEntry<'a>;
        fn key(self: &TableEntry) -> &ListVal;
        fn value(self: &TableEntry) -> *const Val;

        fn table_iter(val: &TableVal) -> UniquePtr<TableIterator<'_>>;

        fn to_addr(addr: &AddrVal) -> Addr;
        fn to_subnet(addr: &SubNetVal) -> Subnet;

        fn enum_size_val(val: &EnumVal) -> UniquePtr<ValPtr>;
        unsafe fn vec_val_at(val: &VectorVal, idx: u32) -> TypedZVal;
        unsafe fn record_get_field(val: &RecordVal, idx: i32) -> TypedZVal;

        fn to_owned_type(ty: &TypePtr) -> UniquePtr<TypePtr>;

        type ValBuilder;
        #[Self = "ValBuilder"]
        #[must_use]
        fn make(root_type: &TypePtr) -> UniquePtr<ValBuilder>;

        fn push_null(self: Pin<&mut ValBuilder>);
        fn push_bool(self: Pin<&mut ValBuilder>, x: bool);
        fn push_count(self: Pin<&mut ValBuilder>, x: u64);
        fn push_int(self: Pin<&mut ValBuilder>, x: i64);
        fn push_double(self: Pin<&mut ValBuilder>, x: f64);
        fn push_string(self: Pin<&mut ValBuilder>, x: &[u8]);
        fn push_pattern(self: Pin<&mut ValBuilder>, exact: &str, anywhere: &str);
        fn push_interval(self: Pin<&mut ValBuilder>, secs: f64);
        fn push_time(self: Pin<&mut ValBuilder>, secs: f64);
        fn push_addr(self: Pin<&mut ValBuilder>, x: &str);
        fn push_subnet(self: Pin<&mut ValBuilder>, addr: &str, prefix: u8);
        fn push_enum(self: Pin<&mut ValBuilder>, type_name: &str, x: u64);
        fn push_port(self: Pin<&mut ValBuilder>, num: u32, proto: TransportProto);
        fn push_opaque(self: Pin<&mut ValBuilder>, name: &str, id: u64);

        fn begin_vector(self: Pin<&mut ValBuilder>);
        fn end_vector(self: Pin<&mut ValBuilder>);

        fn begin_record(self: Pin<&mut ValBuilder>, type_name: &str, names: &[&str]);
        fn next_field(self: Pin<&mut ValBuilder>);
        fn end_record(self: Pin<&mut ValBuilder>);

        fn begin_set(self: Pin<&mut ValBuilder>);
        fn end_set(self: Pin<&mut ValBuilder>);

        fn begin_table(self: Pin<&mut ValBuilder>);
        fn end_table(self: Pin<&mut ValBuilder>);

        fn begin_key(self: Pin<&mut ValBuilder>);
        fn next_in_key(self: Pin<&mut ValBuilder>);
        fn end_key(self: Pin<&mut ValBuilder>);

        fn begin_list(self: Pin<&mut ValBuilder>);
        fn end_list(self: Pin<&mut ValBuilder>);

        #[must_use]
        fn finish(self: Pin<&mut ValBuilder>) -> UniquePtr<ValPtr>;
        fn finish_into(self: Pin<&mut ValBuilder>, vec: Pin<&mut ValPtrVector>);

        #[must_use]
        fn make_vector_type(yield_: &TypePtr) -> UniquePtr<TypePtr>;

        #[must_use]
        fn make_table_type(
            key: UniquePtr<TypePtrVector>,
            val: UniquePtr<TypePtr>,
        ) -> UniquePtr<TypePtr>;

        type Opaque;

        #[must_use]
        fn make_opaque(name: &str, id: u64) -> UniquePtr<ValPtr>;
        fn opaque_id(val: &Val) -> u64;
    }

    #[namespace = "::support"]
    unsafe extern "C++" {
        // Event and related accessors.
        fn event_name(event: &Event) -> &str;
        fn event_make(name: &str, args: UniquePtr<ValPtrVector>) -> Result<UniquePtr<Event>>;
        fn event_make_with_metadata(
            name: &str,
            args: UniquePtr<ValPtrVector>,
            meta_ids: &[u64],
            meta_vals: UniquePtr<ValPtrVector>,
        ) -> Result<UniquePtr<Event>>;

        #[must_use]
        fn event_registry_lookup_metadata(id: u64) -> *const EventMetadataDescriptor;

        #[must_use]
        fn event_registry_lookup_event_arg_type(name: &str, idx: usize) -> *const TypePtr;

        #[must_use]
        fn val_manager_port(port_num: u32) -> *const PortVal;

        #[must_use]
        fn zeek_id_find_type(name: &str) -> &'static TypePtr;

        #[must_use]
        fn zeek_id_find_val(name: &str) -> UniquePtr<ValPtr>;

        #[must_use]
        fn event_handler_exists(name: &str) -> bool;

        fn analyzer_enqueue_conn_event(
            analyzer: Pin<&mut Analyzer>,
            event_name: &str,
            args: UniquePtr<ValPtrVector>,
        );

        #[must_use]
        fn analyzer_conn_val(analyzer: Pin<&mut Analyzer>) -> UniquePtr<ValPtr>;

        fn analyzer_confirm(analyzer: Pin<&mut Analyzer>);
        fn analyzer_weird(analyzer: Pin<&mut Analyzer>, name: &str, addl: &str);
        fn analyzer_limit_reached_weird(
            analyzer: Pin<&mut Analyzer>,
            name: &str,
            limit: usize,
            limit_max: usize,
        );
        fn analyzer_violation(analyzer: Pin<&mut Analyzer>, reason: &str);
    }

    extern "Rust" {
        fn release_opaque_handle(id: u64);
    }
}

/// Safe Rust type mapping Zeek's `zeek::TransportProto`.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TransportProto {
    Unknown,
    Tcp,
    Udp,
    Icmp,
}

impl TryFrom<ffi::TransportProto> for TransportProto {
    type Error = Error;

    fn try_from(value: ffi::TransportProto) -> std::result::Result<Self, Self::Error> {
        Ok(match value {
            ffi::TransportProto::TRANSPORT_TCP => Self::Tcp,
            ffi::TransportProto::TRANSPORT_UDP => Self::Udp,
            ffi::TransportProto::TRANSPORT_ICMP => Self::Icmp,
            ffi::TransportProto::TRANSPORT_UNKNOWN => Self::Unknown,
            _ => Err(Error::UnknownTransportProto(value))?,
        })
    }
}

impl From<TransportProto> for ffi::TransportProto {
    fn from(value: TransportProto) -> Self {
        match value {
            TransportProto::Tcp => Self::TRANSPORT_TCP,
            TransportProto::Udp => Self::TRANSPORT_UDP,
            TransportProto::Icmp => Self::TRANSPORT_ICMP,
            TransportProto::Unknown => Self::TRANSPORT_UNKNOWN,
        }
    }
}

impl TryFrom<ffi::Addr> for IpAddr {
    type Error = Error;

    fn try_from(value: ffi::Addr) -> std::result::Result<Self, Self::Error> {
        let len = value.len;
        Ok(match len {
            4 => {
                let value = &value.bytes.as_slice()[..len.into()];
                let mut bytes: [u8; 4] = Default::default();
                bytes.copy_from_slice(value);
                IpAddr::from(bytes)
            }
            16 => {
                let value = &value.bytes.as_slice()[..len.into()];
                let mut bytes: [u8; 16] = Default::default();
                bytes.copy_from_slice(value);
                IpAddr::from(bytes)
            }
            _ => Err(Error::UnsupportedAddrSize(len))?,
        })
    }
}

impl ffi::TableVal {
    #[allow(clippy::iter_not_returning_iterator)]
    fn iter(&self) -> UniquePtr<ffi::TableIterator<'_>> {
        ffi::table_iter(self)
    }
}

impl<'a> ffi::TableEntry<'a> {
    fn value_ref(&self) -> Option<&'a ffi::Val> {
        // Unlike keys values point to raw data in the table and have a lifetime corresponding to
        // the lifetime `'a` of the iterator which is just the lifetime of the underlying table.
        unsafe { self.value().as_ref() }
    }
}

impl ffi::VectorVal {
    pub fn iter(&self) -> VectorValIter<'_> {
        VectorValIter {
            vec: self,
            index: 0,
            size: self.Size(),
        }
    }

    fn at(&self, idx: u32) -> TypedZVal<'_> {
        assert!(idx < self.Size(), "{} vs {}", idx, self.Size());
        let zval = unsafe { ffi::vec_val_at(self, idx) };
        TypedZVal::new(zval)
    }
}

pub struct VectorValIter<'a> {
    vec: &'a ffi::VectorVal,
    index: u32,
    size: u32,
}

impl<'a> Iterator for VectorValIter<'a> {
    type Item = TypedZVal<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.size {
            return None;
        }

        let val = self.vec.at(self.index);
        self.index += 1;

        Some(val)
    }
}

// Where a `u32` fits into a `usize` we can provide `ExactSizeIterator`.
#[cfg(any(target_pointer_width = "32", target_pointer_width = "64"))]
impl ExactSizeIterator for VectorValIter<'_> {
    fn len(&self) -> usize {
        self.size
            .try_into()
            .expect("should always be able to represent `u32` as `usize`")
    }
}

impl<'a> IntoIterator for &'a ffi::VectorVal {
    type Item = TypedZVal<'a>;
    type IntoIter = VectorValIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl From<&ffi::AddrVal> for ffi::Addr {
    fn from(value: &ffi::AddrVal) -> Self {
        ffi::to_addr(value)
    }
}

impl TryFrom<&ffi::AddrVal> for IpAddr {
    type Error = Error;

    fn try_from(value: &ffi::AddrVal) -> std::result::Result<Self, Self::Error> {
        let addr: ffi::Addr = value.into();
        addr.try_into()
    }
}

impl From<&ffi::SubNetVal> for ffi::Subnet {
    fn from(value: &ffi::SubNetVal) -> Self {
        ffi::to_subnet(value)
    }
}

/// Writer abstraction around [`support::ByteBuffer`].
pub struct ByteBufferWriter<'a> {
    inner: Pin<&'a mut ffi::ByteBuffer>,
}

impl<'a> ByteBufferWriter<'a> {
    #[must_use]
    pub fn new(value: Pin<&'a mut ffi::ByteBuffer>) -> Self {
        Self { inner: value }
    }
}

impl Write for ByteBufferWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        ffi::byte_buffer_append(self.inner.as_mut(), buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Wrap a function returning a pointer to return a ref.
#[doc(hidden)]
#[macro_export]
macro_rules! wrap_unsafe {
    ($name:ident, $unwrapped:ident, $type:ty) => {
        fn $name(&self) -> Option<&$type> {
            unsafe { self.$unwrapped().as_ref() }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! wrap_unsafe_pub {
    ($name:ident, $unwrapped:ident, $type:ty) => {
        pub fn $name(&self) -> Option<&$type> {
            unsafe { self.$unwrapped().as_ref() }
        }
    };
}

impl ffi::ValPtr {
    wrap_unsafe_pub!(val, get, ffi::Val);
}

impl ffi::TypeListPtr {
    wrap_unsafe_pub!(val, get, ffi::TypeList);
}

impl ffi::TypePtr {
    wrap_unsafe_pub!(val, get, ffi::Type);
}

impl ffi::Type {
    wrap_unsafe_pub!(as_type_list, AsTypeList, ffi::TypeList);
    wrap_unsafe_pub!(as_table_type, AsTableType, ffi::TableType);
    wrap_unsafe_pub!(as_record_type, AsRecordType, ffi::RecordType);
    wrap_unsafe_pub!(as_vector_type, AsVectorType, ffi::VectorType);
    wrap_unsafe_pub!(as_enum_type, AsEnumType, ffi::EnumType);
}

impl ffi::PatternVal {
    wrap_unsafe!(as_pattern, AsPattern, ffi::RE_Matcher);
}

impl ffi::RecordVal {
    fn get_field(&self, idx: i32) -> TypedZVal<'_> {
        let inner = unsafe { ffi::record_get_field(self, idx) };
        TypedZVal::new(inner)
    }
}

impl ffi::RecordType {
    pub fn field_name(&self, i: i32) -> Option<std::result::Result<&str, str::Utf8Error>> {
        let name = self.FieldName(i);
        if name.is_null() {
            return None;
        }

        Some(unsafe { CStr::from_ptr(name).to_str() })
    }

    /// # Panics
    ///
    /// - `field_name` must not contain embedded null bytes
    pub fn get_field_type(&self, field_name: &str) -> Option<&ffi::TypePtr> {
        let field_name =
            CString::new(field_name).expect("field names should not contain embedded null bytes");
        let field_name = field_name.as_ptr();

        let field_index = unsafe { self.FieldOffset(field_name) };
        if field_index < 0 {
            return None;
        }

        Some(unsafe { self.GetFieldType(field_index) })
    }
}

impl ffi::Event {
    wrap_unsafe!(metadata, Metadata, CxxVector<ffi::MetadataEntry>);
}

impl ffi::RE_Matcher {
    fn pattern_text(&self) -> std::result::Result<&str, str::Utf8Error> {
        let ptr = self.PatternText();
        assert!(!ptr.is_null());
        unsafe { CStr::from_ptr(ptr) }.to_str()
    }

    fn anywhere_pattern_text(&self) -> std::result::Result<&str, str::Utf8Error> {
        let ptr = self.AnywherePatternText();
        assert!(!ptr.is_null());
        unsafe { CStr::from_ptr(ptr) }.to_str()
    }
}

#[must_use]
pub fn event_registry_lookup_event_arg_type(
    name: &str,
    idx: usize,
) -> Option<&'static ffi::TypePtr> {
    thread_local! {
        static CACHE: RefCell<HashMap<String, Vec<Option<&'static ffi::TypePtr>>>> =
            RefCell::new(HashMap::new());
    }

    CACHE.with_borrow_mut(|cache| {
        if let Some(args) = cache.get(name)
            && let Some(&result) = args.get(idx)
        {
            return result;
        }

        let result = unsafe { ffi::event_registry_lookup_event_arg_type(name, idx).as_ref() };
        let args = cache.entry(name.to_owned()).or_default();
        if args.len() <= idx {
            args.resize(idx + 1, None);
        }
        args[idx] = result;
        result
    })
}

#[must_use]
pub fn event_registry_lookup_metadata(id: u64) -> Option<&'static ffi::EventMetadataDescriptor> {
    thread_local! {
        static CACHE: RefCell<HashMap<u64, Option<&'static ffi::EventMetadataDescriptor>>> =
            RefCell::new(HashMap::new());
    }

    CACHE.with_borrow_mut(|cache| {
        *cache
            .entry(id)
            .or_insert_with(|| unsafe { ffi::event_registry_lookup_metadata(id).as_ref() })
    })
}

unsafe impl Send for ffi::PluginWrapper {}
unsafe impl Sync for ffi::PluginWrapper {}

/// Convert a value possibly containing borrowed data to one owning its data.
pub trait IntoOwned {
    type Owned: 'static;
    fn into_owned(self) -> Self::Owned;
}
