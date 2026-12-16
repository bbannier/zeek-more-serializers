#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

#include "zeek/CompHash.h"
#include "zeek/Dict.h"
#include "zeek/EventRegistry.h"
#include "zeek/ID.h"
#include "zeek/IntrusivePtr.h"
#include "zeek/OpaqueVal.h"
#include "zeek/Type.h"
#include "zeek/Val.h"
#include "zeek/ZVal.h"
#include "zeek/analyzer/Analyzer.h"
#include "zeek/cluster/Event.h"

#include "rust/cxx.h"

void release_opaque_handle(uint64_t id) noexcept;

using zeek::TypeTag;

struct Addr;
struct Subnet;
struct TypedZVal;

template <typename T> inline auto wrap(T &&x) {
  return std::make_unique<zeek::ValPtr>(std::forward<T>(x));
}

namespace support {

using ByteBuffer = std::vector<std::byte>;

class TableEntry {
public:
  TableEntry(zeek::ListValPtr key, zeek::ValPtr value)
      : key_(std::move(key)), value_(std::move(value)) {}

  TableEntry(TableEntry &&) = default;

  const zeek::ListVal &key() const { return *key_; }
  const zeek::Val *value() const { return value_.get(); }

private:
  zeek::ListValPtr key_;
  zeek::ValPtr value_;
};

// Helper class to pass a vector of unique_ptr by value from Rust to C++.
template <typename T> class PtrVector {
  std::vector<T> vals;

public:
  PtrVector() = default;
  PtrVector(const PtrVector &) = delete;
  PtrVector(PtrVector &&b) noexcept { std::swap(this->vals, b.vals); }

  void push(std::unique_ptr<T> x) { vals.emplace_back(std::move(*x)); }
  void emplace(T val) { vals.emplace_back(std::move(val)); }

  static auto make(size_t initial_capacity) {
    auto xs = std::make_unique<PtrVector>();
    xs->vals.reserve(initial_capacity);
    return xs;
  }

  auto size() const { return vals.size(); }
  auto data() && { return std::move(vals); }
};

using ValPtrVector = PtrVector<zeek::ValPtr>;
using TypePtrVector = PtrVector<zeek::TypePtr>;

/// Stack-based builder for constructing Zeek values. Callers must ensure
/// begin/end calls are balanced and that next_field/next_in_key are called the
/// correct number of times; violations are caught by asserts in debug builds.
class ValBuilder {
  std::vector<zeek::ValPtr> stack_;
  std::vector<zeek::TypePtr> type_stack_;
  std::vector<size_t> frame_stack_;

  struct TableContext {
    zeek::TableTypePtr table_type;
    size_t key_idx = 0;
  };
  std::vector<TableContext> table_contexts_;

  struct RecordContext {
    zeek::RecordTypePtr record_type;
    std::vector<std::string> field_names;
    size_t field_idx = 0;
  };
  std::vector<RecordContext> record_contexts_;

  void push_val(zeek::ValPtr val);
  const zeek::TypePtr &current_type() const;
  zeek::ValPtr take_result();

public:
  static std::unique_ptr<ValBuilder> make(const zeek::TypePtr &root_type);

  void push_null();
  void push_bool(bool x);
  void push_count(uint64_t x);
  void push_int(int64_t x);
  void push_double(double x);
  void push_string(rust::Slice<const uint8_t> x);
  void push_pattern(rust::Str exact, rust::Str anywhere);
  void push_interval(double secs);
  void push_time(double secs);
  void push_addr(rust::Str x);
  void push_subnet(rust::Str addr, uint8_t prefix);
  void push_enum(rust::Str type_name, uint64_t x);
  void push_port(uint32_t num, TransportProto proto);
  void push_opaque(rust::Str name, uint64_t id);

  void begin_vector();
  void end_vector();

  void begin_record(rust::Str type_name, rust::Slice<const rust::Str> names);
  void next_field();
  void end_record();

  void begin_set();
  void end_set();

  void begin_table();
  void end_table();

  void begin_key();
  void next_in_key();
  void end_key();

  void begin_list();
  void end_list();

  std::unique_ptr<zeek::ValPtr> finish();
  void finish_into(ValPtrVector &vec);
};

struct TableIterator {
  TableIterator(const zeek::TableVal &table) : dict(table.Get()) {
    if (dict) {
      cur = dict->begin();
      end = dict->end();
      h = table.GetTableHash();
    }
  }

  std::unique_ptr<TableEntry> next() const {
    // We _have_ to return a value and not a ref/ptr
    // here since the current entry is a local value.
    //
    // TODO(bbannier): Figure out a way to return a ref (with `ZVals`?).
    if (!dict || cur == end)
      return nullptr;

    auto &val = *cur++;

    auto key = h->RecoverVals(*val.GetHashKey());
    const auto &value = val.value->GetVal();

    return std::make_unique<TableEntry>(std::move(key), value);
  }

  const zeek::PDict<zeek::TableEntryVal> *dict = nullptr;

  mutable zeek::DictIterator<zeek::TableEntryVal> cur;
  zeek::DictIterator<zeek::TableEntryVal> end;

  const zeek::detail::CompositeHash *h;
};

std::unique_ptr<TableIterator> table_iter(const zeek::TableVal &table);

Addr to_addr(const zeek::AddrVal &val);
Subnet to_subnet(const zeek::SubNetVal &val);

std::unique_ptr<zeek::ValPtr> enum_size_val(const zeek::EnumVal &x);
TypedZVal vec_val_at(const zeek::VectorVal &xs, unsigned int idx);
TypedZVal record_get_field(const zeek::RecordVal &val, int32_t field);

const std::vector<zeek::TypePtr> &table_indices(const zeek::TableType &ty);

std::unique_ptr<zeek::TypeList>
make_typelist(rust::Slice<zeek::TypePtr *const> xs);

std::unique_ptr<zeek::TypePtr> to_owned_type(const zeek::TypePtr &ty);

std::unique_ptr<zeek::TypePtr> to_owned_type(const zeek::TypePtr &ty);

std::unique_ptr<zeek::TypePtr> make_vector_type(const zeek::TypePtr &yield);
std::unique_ptr<zeek::TypePtr>
make_table_type(std::unique_ptr<TypePtrVector> key,
                std::unique_ptr<zeek::TypePtr> val);

void byte_buffer_append(ByteBuffer &vec, rust::Slice<const uint8_t> data);

rust::Str event_name(const zeek::cluster::Event &event);

std::unique_ptr<zeek::cluster::Event>
event_make(rust::Str name, std::unique_ptr<support::ValPtrVector> args);

std::unique_ptr<zeek::cluster::Event>
event_make_with_metadata(rust::Str name,
                         std::unique_ptr<support::ValPtrVector> args,
                         rust::Slice<const uint64_t> meta_ids,
                         std::unique_ptr<support::ValPtrVector> meta_vals);

const zeek::EventMetadataDescriptor *
event_registry_lookup_metadata(uint64_t id);

zeek::TypePtr const *event_registry_lookup_event_arg_type(rust::Str name,
                                                          size_t idx);

const zeek::PortVal *val_manager_port(uint32_t port_num);

const zeek::TypePtr &zeek_id_find_type(rust::Str name);

bool event_handler_exists(rust::Str name);
void analyzer_enqueue_conn_event(zeek::analyzer::Analyzer &analyzer,
                                 rust::Str event_name,
                                 std::unique_ptr<ValPtrVector> args);
std::unique_ptr<zeek::ValPtr>
analyzer_conn_val(zeek::analyzer::Analyzer &analyzer);
void analyzer_confirm(zeek::analyzer::Analyzer &analyzer);
std::unique_ptr<zeek::ValPtr> zeek_id_find_val(rust::Str name);
void analyzer_weird(zeek::analyzer::Analyzer &analyzer, rust::Str name,
                    rust::Str addl);
void analyzer_limit_reached_weird(zeek::analyzer::Analyzer &analyzer,
                                  rust::Str name, size_t limit,
                                  size_t limit_max);
void analyzer_violation(zeek::analyzer::Analyzer &analyzer, rust::Str reason);

struct Opaque : zeek::OpaqueVal {
  std::string name;
  uint64_t id = 0;

  static zeek::OpaqueTypePtr cached_type(const std::string &name) {
    static std::unordered_map<std::string, zeek::OpaqueTypePtr> cache;

    if (auto it = cache.find(name); it != cache.end())
      return it->second;

    auto ty = zeek::make_intrusive<zeek::OpaqueType>(name);
    cache.insert({name, ty});
    return ty;
  }

  const char *OpaqueName() const override { return name.c_str(); }

public:
  Opaque(std::string name, uint64_t id)
      : OpaqueVal(cached_type(name)), name(std::move(name)), id(id) {}
  ~Opaque() override { release_opaque_handle(id); }
};

inline auto make_opaque(rust::Str name, uint64_t id) {
  return wrap(
      zeek::make_intrusive<Opaque>(std::string{name.data(), name.size()}, id));
}

inline auto opaque_id(const zeek::Val &val) {
  return dynamic_cast<const Opaque &>(val).id;
}

} // namespace support
