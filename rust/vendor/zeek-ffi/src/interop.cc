#include "interop.h"

#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstring>
#include <format>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <unordered_map>
#include <zeek/ID.h>

#include "zeek/EventHandler.h"
#include "zeek/IPAddr.h"
#include "zeek/IntrusivePtr.h"
#include "zeek/Type.h"
#include "zeek/Val.h"

#include "zeek/ZVal.h"
#include "zeek/script_opt/CPP/RuntimeOps.h"

#ifdef CORROSION_BUILD
#include "zeek_ffi_cxx/lib.h"
#else
#include "zeek_ffi_cxx/src/lib.rs.h"
#endif

namespace support {

std::unique_ptr<TableIterator> table_iter(const zeek::TableVal &table) {
  return std::make_unique<TableIterator>(table);
}

Addr to_addr(const zeek::IPAddr &addr) {
  const uint8_t *data = nullptr;
  auto len = addr.GetBytes(reinterpret_cast<const uint32_t **>(&data)) * 4;

  Addr result;
  result.len = len;

  std::copy_n(data, len, result.bytes.begin());

  return result;
}

Addr to_addr(const zeek::AddrVal &val) { return to_addr(val.Get()); }

Subnet to_subnet(const zeek::SubNetVal &val) {
  auto addr = to_addr(val.Prefix());

  return Subnet{.prefix = addr, .width = val.Width()};
}

TypedZVal vec_val_at(const zeek::VectorVal &xs, unsigned int idx) {
  auto nil = TypedZVal{.val = nullptr, .type_ = nullptr};
  if (idx >= xs.Size())
    return nil;

  const auto &x = xs.RawVec()[idx];
  if (!x)
    return nil;

  const auto &yield_type = xs.RawYieldType();
  auto *yield_types = xs.RawYieldTypes();
  const auto &ty = yield_types ? (*yield_types)[idx] : yield_type;
  if (!ty)
    return nil;

  return TypedZVal{.val = &*x, .type_ = ty.get()};
}

std::unique_ptr<zeek::ValPtr> enum_size_val(const zeek::EnumVal &x) {
  // Needed since `SizeVal` returns a value.
  // TODO(bbannier): Change Zeek definition to return a `const` ref.
  auto val = x.SizeVal();
  return std::make_unique<zeek::ValPtr>(val);
}

TypedZVal record_get_field(const zeek::RecordVal &rec, int32_t field) {
  auto nil = TypedZVal{.val = nullptr, .type_ = nullptr};

  if (!rec.HasField(field))
    // Field unset.
    return nil;

  const auto *rt = rec.GetType()->AsRecordType();

  if (field >= rt->NumFields())
    // Field unknown.
    return nil;

  // To get the actual ZVal we need to use script_opt's `CPPRuntime`
  // since it is a friend of `RecordVal` 🤦.
  //
  // TODO(bbannier): Change `RecordVal::RawOptField` from `protected` to
  // `public` (the class is `final` anyway). When we do that `RecordVal` can
  // also unfriend `CPPRuntime`.
  zeek::detail::CPPRuntime runtime;
  const auto &x = runtime.RawField(&const_cast<zeek::RecordVal &>(rec), field);

  const auto &ty = rt->GetFieldType(field);
  if (!ty)
    return nil;

  return TypedZVal{.val = &x, .type_ = ty.get()};
}

std::unique_ptr<zeek::TypePtr> to_owned_type(const zeek::TypePtr &ty) {
  return std::make_unique<zeek::TypePtr>(ty);
}

struct UnknownField : std::runtime_error {
  UnknownField(std::string_view name)
      : std::runtime_error(std::format("unknown field {}", name)) {}
};

struct KeyValueInconsistent : std::runtime_error {
  KeyValueInconsistent(size_t num_keys, size_t num_values)
      : std::runtime_error(
            std::format("number of keys and values is inconsistent: {} vs. {}",
                        num_keys, num_values)) {}
};

std::unique_ptr<ValBuilder> ValBuilder::make(const zeek::TypePtr &root_type) {
  auto b = std::make_unique<ValBuilder>();
  b->type_stack_.push_back(root_type);
  return b;
}

void ValBuilder::push_val(zeek::ValPtr val) {
  stack_.emplace_back(std::move(val));
}

const zeek::TypePtr &ValBuilder::current_type() const {
  assert(!type_stack_.empty());
  return type_stack_.back();
}

void ValBuilder::push_null() { push_val(zeek::Val::nil); }

void ValBuilder::push_bool(bool x) { push_val(zeek::val_mgr->Bool(x)); }

void ValBuilder::push_count(uint64_t x) { push_val(zeek::val_mgr->Count(x)); }

void ValBuilder::push_int(int64_t x) { push_val(zeek::val_mgr->Int(x)); }

void ValBuilder::push_double(double x) {
  push_val(zeek::make_intrusive<zeek::DoubleVal>(x));
}

void ValBuilder::push_string(rust::Slice<const uint8_t> x) {
  if (x.empty()) {
    push_val(zeek::val_mgr->EmptyString());
    return;
  }
  push_val(zeek::make_intrusive<zeek::StringVal>(
      x.length(), reinterpret_cast<const char *>(x.data())));
}

void ValBuilder::push_pattern(rust::Str exact_, rust::Str anywhere_) {
  auto exact = std::string{exact_.begin(), exact_.end()};
  auto anywhere = std::string{anywhere_.begin(), anywhere_.end()};
  auto re = std::make_unique<zeek::RE_Matcher>(exact.c_str(), anywhere.c_str());
  push_val(zeek::make_intrusive<zeek::PatternVal>(re.release()));
}

void ValBuilder::push_interval(double secs) {
  push_val(zeek::make_intrusive<zeek::IntervalVal>(secs));
}

void ValBuilder::push_time(double secs) {
  push_val(zeek::make_intrusive<zeek::TimeVal>(secs));
}

void ValBuilder::push_addr(rust::Str addr_) {
  std::string addr{addr_.begin(), addr_.end()};
  push_val(zeek::make_intrusive<zeek::AddrVal>(addr));
}

void ValBuilder::push_subnet(rust::Str addr_, uint8_t prefix) {
  std::string s{addr_.begin(), addr_.end()};
  push_val(zeek::make_intrusive<zeek::SubNetVal>(
      zeek::IPPrefix{zeek::IPAddr{s.c_str()}, prefix}));
}

void ValBuilder::push_enum(rust::Str type_name_, uint64_t x) {
  auto name = std::string_view{type_name_.begin(), type_name_.end()};
  const auto &ty_ptr = zeek::id::find_type(name);
  auto *ty = ty_ptr->AsEnumType();
  if (!ty)
    throw std::runtime_error(
        std::format("type '{}' is not an enum type", name));
  push_val(const_cast<zeek::EnumType *>(ty)->GetEnumVal(x));
}

void ValBuilder::push_port(uint32_t num, TransportProto proto) {
  push_val(zeek::val_mgr->Port(num, proto));
}

void ValBuilder::begin_vector() {
  frame_stack_.push_back(stack_.size());
  auto &ty = current_type();
  auto vt = zeek::cast_intrusive<zeek::VectorType>(ty);
  if (!vt)
    throw std::runtime_error("expected vector type");
  type_stack_.push_back(vt->Yield());
}

void ValBuilder::end_vector() {
  assert(!type_stack_.empty());
  type_stack_.pop_back();
  assert(!frame_stack_.empty());
  auto frame = frame_stack_.back();
  frame_stack_.pop_back();

  std::vector<std::optional<zeek::ZVal>> elements;
  elements.reserve(stack_.size() - frame);

  for (auto i = frame; i < stack_.size(); ++i) {
    auto &v = stack_[i];
    if (v) {
      auto ty = v->GetType();
      elements.emplace_back(zeek::ZVal(std::move(v), ty));
    } else {
      elements.emplace_back(std::nullopt);
    }
  }
  stack_.erase(stack_.begin() + frame, stack_.end());

  auto ty = zeek::cast_intrusive<zeek::VectorType>(current_type());
  auto result = zeek::make_intrusive<zeek::VectorVal>(std::move(ty), &elements);
  push_val(std::move(result));
}

void ValBuilder::begin_record(rust::Str type_name_,
                              rust::Slice<const rust::Str> names) {
  assert(!names.empty());
  frame_stack_.push_back(stack_.size());
  auto name = std::string_view{type_name_.begin(), type_name_.end()};
  const auto &ty_ptr = zeek::id::find_type(name);
  auto rt = zeek::cast_intrusive<zeek::RecordType>(ty_ptr);

  std::vector<std::string> field_names;
  field_names.reserve(names.size());
  for (const auto &n : names)
    field_names.emplace_back(n.data(), n.size());

  auto field_offset = rt->FieldOffset(field_names[0].c_str());
  if (field_offset < 0)
    throw UnknownField(field_names[0]);
  type_stack_.push_back(rt->GetFieldType(field_offset));

  record_contexts_.push_back({std::move(rt), std::move(field_names), 0});
}

void ValBuilder::next_field() {
  assert(!type_stack_.empty());
  type_stack_.pop_back();
  assert(!record_contexts_.empty());
  auto &ctx = record_contexts_.back();
  ctx.field_idx++;
  assert(ctx.field_idx < ctx.field_names.size());
  auto &name = ctx.field_names[ctx.field_idx];
  auto field_offset = ctx.record_type->FieldOffset(name.c_str());
  if (field_offset < 0)
    throw UnknownField(name);
  type_stack_.push_back(ctx.record_type->GetFieldType(field_offset));
}

void ValBuilder::end_record() {
  assert(!type_stack_.empty());
  type_stack_.pop_back();
  assert(!record_contexts_.empty());
  auto ctx = std::move(record_contexts_.back());
  record_contexts_.pop_back();
  assert(!frame_stack_.empty());
  auto frame = frame_stack_.back();
  frame_stack_.pop_back();

  assert(stack_.size() - frame == ctx.field_names.size());
  auto rec = zeek::make_intrusive<zeek::RecordVal>(ctx.record_type);

  for (size_t i = 0; i < ctx.field_names.size(); ++i) {
    auto idx = ctx.record_type->FieldOffset(ctx.field_names[i].c_str());
    rec->Assign(idx, std::move(stack_[frame + i]));
  }
  stack_.erase(stack_.begin() + frame, stack_.end());

  push_val(std::move(rec));
}

void ValBuilder::begin_set() {
  frame_stack_.push_back(stack_.size());
  auto tt = zeek::cast_intrusive<zeek::TableType>(current_type());
  table_contexts_.push_back({std::move(tt)});
}

void ValBuilder::end_set() {
  assert(!table_contexts_.empty());
  table_contexts_.pop_back();
  assert(!frame_stack_.empty());
  auto frame = frame_stack_.back();
  frame_stack_.pop_back();

  auto ty = zeek::cast_intrusive<zeek::TableType>(current_type());
  auto t = zeek::make_intrusive<zeek::TableVal>(std::move(ty));

  for (auto i = frame; i < stack_.size(); ++i)
    t->Assign(std::move(stack_[i]), nullptr);

  stack_.erase(stack_.begin() + frame, stack_.end());
  push_val(std::move(t));
}

void ValBuilder::begin_table() {
  frame_stack_.push_back(stack_.size());
  auto tt = zeek::cast_intrusive<zeek::TableType>(current_type());
  type_stack_.push_back(tt->Yield());
  table_contexts_.push_back({std::move(tt)});
}

void ValBuilder::end_table() {
  assert(!table_contexts_.empty());
  table_contexts_.pop_back();
  assert(!type_stack_.empty());
  type_stack_.pop_back();
  assert(!frame_stack_.empty());
  auto frame = frame_stack_.back();
  frame_stack_.pop_back();

  auto ty = zeek::cast_intrusive<zeek::TableType>(current_type());
  auto t = zeek::make_intrusive<zeek::TableVal>(std::move(ty));

  auto count = stack_.size() - frame;
  if (count % 2 != 0)
    throw KeyValueInconsistent(count / 2 + 1, count / 2);

  for (auto i = frame; i < stack_.size(); i += 2)
    t->Assign(std::move(stack_[i]), std::move(stack_[i + 1]));

  stack_.erase(stack_.begin() + frame, stack_.end());
  push_val(std::move(t));
}

void ValBuilder::begin_key() {
  assert(!table_contexts_.empty());
  frame_stack_.push_back(stack_.size());
  auto &ctx = table_contexts_.back();
  ctx.key_idx = 0;
  auto &idx_types = ctx.table_type->GetIndexTypes();
  assert(!idx_types.empty());
  type_stack_.push_back(idx_types[0]);
}

void ValBuilder::next_in_key() {
  assert(!type_stack_.empty());
  type_stack_.pop_back();
  assert(!table_contexts_.empty());
  auto &ctx = table_contexts_.back();
  ctx.key_idx++;
  auto &idx_types = ctx.table_type->GetIndexTypes();
  assert(ctx.key_idx < idx_types.size());
  type_stack_.push_back(idx_types[ctx.key_idx]);
}

void ValBuilder::end_key() {
  assert(!type_stack_.empty());
  type_stack_.pop_back();
  assert(!frame_stack_.empty());
  auto frame = frame_stack_.back();
  frame_stack_.pop_back();

  auto list = zeek::make_intrusive<zeek::ListVal>(zeek::TYPE_ANY);
  for (auto i = frame; i < stack_.size(); ++i)
    list->Append(std::move(stack_[i]));

  stack_.erase(stack_.begin() + frame, stack_.end());
  push_val(std::move(list));
}

void ValBuilder::begin_list() { frame_stack_.push_back(stack_.size()); }

void ValBuilder::end_list() {
  assert(!frame_stack_.empty());
  auto frame = frame_stack_.back();
  frame_stack_.pop_back();

  auto list = zeek::make_intrusive<zeek::ListVal>(zeek::TYPE_ANY);
  for (auto i = frame; i < stack_.size(); ++i)
    list->Append(std::move(stack_[i]));

  stack_.erase(stack_.begin() + frame, stack_.end());
  push_val(std::move(list));
}

zeek::ValPtr ValBuilder::take_result() {
  assert(stack_.size() == 1);
  assert(type_stack_.size() == 1);
  assert(frame_stack_.empty());
  assert(table_contexts_.empty());
  assert(record_contexts_.empty());
  auto result = std::move(stack_.back());
  stack_.pop_back();
  return result;
}

std::unique_ptr<zeek::ValPtr> ValBuilder::finish() {
  return wrap(take_result());
}

void ValBuilder::finish_into(ValPtrVector &vec) { vec.emplace(take_result()); }

std::unique_ptr<zeek::TypePtr> make_vector_type(const zeek::TypePtr &yield) {
  auto ty = zeek::make_intrusive<zeek::VectorType>(yield);
  return std::make_unique<zeek::TypePtr>(ty);
}

std::unique_ptr<zeek::TypePtr>
make_table_type(std::unique_ptr<TypePtrVector> key_,
                std::unique_ptr<zeek::TypePtr> val) {
  auto key = zeek::make_intrusive<zeek::TypeList>();
  std::ranges::for_each(std::move(*key_).data(),
                        [&](auto &&x) { key->Append(x); });

  auto yield = val ? std::move(*val) : nullptr;
  return std::make_unique<zeek::TypePtr>(
      zeek::make_intrusive<zeek::TableType>(key, std::move(yield)));
}

void byte_buffer_append(ByteBuffer &vec, rust::Slice<const uint8_t> data) {
  auto size = vec.size();
  vec.resize(size + data.size());
  std::memcpy(vec.data() + size, data.data(), data.size());
}

rust::Str event_name(const zeek::cluster::Event &event) {
  auto name = event.HandlerName();
  return rust::Str{name.data(), name.size()};
}

struct UnknownEvent : std::runtime_error {
  UnknownEvent(std::string_view name)
      : std::runtime_error(std::format("unknown event {}", name)) {}
};

zeek::EventHandler *event_lookup_cached(std::string_view name) {
  static auto cache =
      std::unordered_map<std::string_view, zeek::EventHandler *>{};

  if (cache.contains(name))
    return cache[name];

  auto *handler = zeek::event_registry->Lookup(name);
  if (!handler)
    throw UnknownEvent(name);

  cache[name] = handler;
  return handler;
}

std::unique_ptr<zeek::cluster::Event>
event_make(rust::Str name_, std::unique_ptr<support::ValPtrVector> args_) {
  auto name = std::string_view{name_.data(), name_.size()};
  auto *handler = event_lookup_cached(name);
  assert(handler);

  zeek::Args args;
  if (args_)
    args = std::move(*args_).data();

  auto event = zeek::cluster::Event(handler, std::move(args), {});
  return std::make_unique<zeek::cluster::Event>(std::move(event));
}

std::unique_ptr<zeek::cluster::Event>
event_make_with_metadata(rust::Str name_,
                         std::unique_ptr<support::ValPtrVector> args_,
                         rust::Slice<const uint64_t> meta_ids,
                         std::unique_ptr<support::ValPtrVector> meta_vals_) {
  auto name = std::string_view{name_.data(), name_.size()};
  auto *handler = event_lookup_cached(name);
  assert(handler);

  zeek::Args args;
  if (args_)
    args = std::move(*args_).data();

  zeek::detail::EventMetadataVectorPtr meta;
  if (meta_vals_ && !meta_ids.empty()) {
    assert(meta_ids.size() == meta_vals_->size());
    auto vals = std::move(*meta_vals_).data();
    meta = std::make_unique<zeek::detail::EventMetadataVector>();
    meta->reserve(meta_ids.size());
    for (size_t i = 0; i < meta_ids.size(); ++i)
      meta->emplace_back(meta_ids[i], std::move(vals[i]));
  }

  auto event = zeek::cluster::Event(handler, std::move(args), std::move(meta));
  return std::make_unique<zeek::cluster::Event>(std::move(event));
}

const zeek::EventMetadataDescriptor *
event_registry_lookup_metadata(uint64_t id) {
  // Since Zeek has a bounded set of metadata values we can probably cache all
  // values as well.
  static auto cache =
      std::unordered_map<uint64_t, const zeek::EventMetadataDescriptor *>{};

  if (cache.contains(id))
    return cache[id];

  auto meta = zeek::event_registry->LookupMetadata(id);
  if (meta)
    cache[id] = meta;

  return meta;
}

zeek::TypePtr const *event_registry_lookup_event_arg_type(rust::Str name_,
                                                          size_t idx) {
  auto name = std::string_view{name_.data(), name_.size()};

  auto *handler = event_lookup_cached(name);
  assert(handler);

  auto &&ty = handler->GetType();
  if (!ty)
    return nullptr;

  auto &&params = ty->Params();
  if (!params)
    return nullptr;

  auto *type = &params->GetFieldType(idx);

  return type;
}

const zeek::PortVal *val_manager_port(uint32_t port_num) {
  return zeek::val_mgr->Port(port_num).get();
}

const zeek::TypePtr &zeek_id_find_type(rust::Str name_) {
  auto name = std::string_view{name_.begin(), name_.end()};
  return zeek::id::find_type(name);
}

bool event_handler_exists(rust::Str name_) {
  auto name = std::string_view{name_.data(), name_.size()};
  auto *handler = zeek::event_registry->Lookup(name);
  return handler && static_cast<bool>(*handler);
}

void analyzer_enqueue_conn_event(zeek::analyzer::Analyzer &analyzer,
                                 rust::Str event_name_,
                                 std::unique_ptr<ValPtrVector> args_) {
  auto name = std::string_view{event_name_.data(), event_name_.size()};
  auto *handler = event_lookup_cached(name);
  if (!handler)
    return;

  zeek::Args args;
  if (args_)
    args = std::move(*args_).data();

  analyzer.EnqueueConnEvent(handler, std::move(args));
}

std::unique_ptr<zeek::ValPtr>
analyzer_conn_val(zeek::analyzer::Analyzer &analyzer) {
  return wrap(analyzer.ConnVal());
}

void analyzer_confirm(zeek::analyzer::Analyzer &analyzer) {
  analyzer.AnalyzerConfirmation();
}

std::unique_ptr<zeek::ValPtr> zeek_id_find_val(rust::Str name) {
  auto val = zeek::id::find_val(std::string_view(name.data(), name.size()));
  return wrap(val);
}

void analyzer_weird(zeek::analyzer::Analyzer &analyzer, rust::Str name,
                    rust::Str addl) {
  analyzer.Weird(std::string(name).c_str(), std::string(addl).c_str());
}

void analyzer_limit_reached_weird(zeek::analyzer::Analyzer &analyzer,
                                  rust::Str name, size_t limit,
                                  size_t limit_max) {
  analyzer.LimitReachedWeird(std::string(name).c_str(), limit, limit_max);
}

void analyzer_violation(zeek::analyzer::Analyzer &analyzer, rust::Str reason) {
  analyzer.AnalyzerViolation(std::string(reason).c_str());
}

} // namespace support
