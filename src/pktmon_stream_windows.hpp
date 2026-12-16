#pragma once

#include <windows.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <functional>
#include <utility>
#include <vector>

// Pktmon's user-mode API has no SDK header or import library. These ABI
// declarations follow Microsoft's Pktmon function reference.
namespace portdog_pktmon {

struct Packet {
  std::vector<std::uint8_t> bytes;
  std::uint16_t type = 0, direction = 0, component = 0, edge = 0, processor = 0;
  std::uint16_t packet_count = 0, appearance_count = 0;
  std::uint16_t timestamp_layout = 0;
  std::uint32_t metadata_offset = 0, packet_offset = 0, data_size = 0;
  std::uint64_t metadata_tail32 = 0;
  std::uint64_t group = 0, timestamp = 0, lost = 0;
};

namespace abi {
struct Metadata {
  UINT64 group;
  UINT16 packet_count, appearance_count, direction, type, component, edge, reserved;
  UINT32 drop_reason, drop_location;
  UINT16 processor;
  LARGE_INTEGER timestamp;
};
struct Descriptor {
  const void* data;
  UINT32 size, metadata_offset, packet_offset, packet_length, missed_write, missed_read;
};
using DataCallback = void (CALLBACK*)(void*, const Descriptor*);
using EventCallback = void (CALLBACK*)(void*, const void*, int);
struct Configuration {
  void* context;
  EventCallback event;
  DataCallback data;
  UINT16 buffer_multiplier, truncation;
};
union IpAddress {
  ULONG v4;
  UCHAR v4_bytes[4];
  ULONGLONG v6[2];
  UCHAR v6_bytes[16];
};
struct Constraint {
  WCHAR name[64];
  UINT present;
  UCHAR mac1[6], mac2[6];
  USHORT vlan, ether_type, dscp;
  UCHAR transport;
  IpAddress ip1, ip2;
  UCHAR prefix1, prefix2;
  USHORT port1, port2;
  UCHAR tcp_flags;
  ULONG encap;
  USHORT vxlan_port;
  UINT64 packets, bytes;
};
static_assert(offsetof(Metadata, timestamp) == 40 && sizeof(Metadata) == 48,
              "Unexpected Pktmon metadata layout");
}  // namespace abi

// Start/stop and destruction belong to the owning thread. The callback runs
// on Pktmon's reader thread and owns its copied packet. Do not stop from it.
class Stream {
 public:
  using Callback = std::function<void(Packet)>;
  static constexpr UINT16 ethernet = 1, ip = 3, tcp = 5, udp = 6, l4 = 11;
  static constexpr UINT16 in = 1, out = 2, rx = 3, tx = 4, ingress = 5, egress = 6;

  Stream() = default;
  Stream(const Stream&) = delete;
  Stream& operator=(const Stream&) = delete;
  ~Stream() { stop(); }

  bool start(Callback callback) {
    stop();
    error_ = S_OK;
    pending_loss_ = 0;
    callback_ = std::move(callback);
    if (!callback_) return fail(E_INVALIDARG);
    module_ = LoadLibraryExW(L"Pktmonapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module_) return fail(HRESULT_FROM_WIN32(GetLastError()));
    if (!load(initialize_, "PacketMonitorInitialize") ||
        !load(uninitialize_, "PacketMonitorUninitialize") ||
        !load(create_session_, "PacketMonitorCreateLiveSession") ||
        !load(close_session_, "PacketMonitorCloseSessionHandle") ||
        !load(enumerate_, "PacketMonitorEnumDataSources") ||
        !load(add_source_, "PacketMonitorAddSingleDataSourceToSession") ||
        !load(add_constraint_, "PacketMonitorAddCaptureConstraint") ||
        !load(create_stream_, "PacketMonitorCreateRealtimeStream") ||
        !load(close_stream_, "PacketMonitorCloseRealtimeStream") ||
        !load(attach_, "PacketMonitorAttachOutputToSession") ||
        !load(active_, "PacketMonitorSetSessionActive")) return fail(error_);

    HRESULT result = initialize_(0x00010000, nullptr, &monitor_);
    if (FAILED(result)) return fail(result);
    result = create_session_(monitor_, L"Portdog DNS", &session_);
    if (FAILED(result)) return fail(result);

    // Select registered components for this session only. Hidden entries
    // can refer to the same component and should not be added twice.
    SIZE_T needed = 0;
    enumerate_(monitor_, 0, FALSE, 0, &needed, nullptr);
    if (needed < offsetof(SourceList, sources) + sizeof(void*) || needed > 16 * 1024 * 1024)
      return fail(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
    std::vector<std::uintptr_t> storage((needed + sizeof(std::uintptr_t) - 1) /
                                        sizeof(std::uintptr_t));
    auto* list = reinterpret_cast<SourceList*>(storage.data());
    result = enumerate_(monitor_, 0, FALSE, storage.size() * sizeof(std::uintptr_t), &needed, list);
    if (FAILED(result)) return fail(result);
    const auto capacity = storage.size() * sizeof(std::uintptr_t);
    if (needed > capacity || list->count == 0 ||
        list->count > (capacity - offsetof(SourceList, sources)) / sizeof(void*))
      return fail(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
    for (UINT32 i = 0; i < list->count; ++i) {
      const void* source = nullptr;
      const auto* raw = reinterpret_cast<const UCHAR*>(list);
      std::memcpy(&source, raw + offsetof(SourceList, sources) + i * sizeof(source), sizeof(source));
      if (!source) return fail(HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
      result = add_source_(session_, source);
      if (FAILED(result)) return fail(result);
    }

    // Each constraint is an OR alternative. Restrict this session to DNS UDP.
    for (bool source_port : {true, false}) {
      abi::Constraint constraint{};
      const wchar_t* name = source_port ? L"DNS source" : L"DNS destination";
      std::wmemcpy(constraint.name, name, std::wcslen(name) + 1);
      constraint.present = (1u << 5) | (1u << (source_port ? 11 : 12));
      constraint.transport = 17;
      if (source_port) constraint.port1 = 53;
      else constraint.port2 = 53;
      result = add_constraint_(session_, &constraint);
      if (FAILED(result)) return fail(result);
    }

    const abi::Configuration config{this, on_event, on_data, 4, 9000};
    result = create_stream_(monitor_, &config, &stream_);
    if (FAILED(result)) return fail(result);
    result = attach_(session_, stream_);
    if (FAILED(result)) return fail(result);
    running_ = true;
    result = active_(session_, TRUE);
    if (FAILED(result)) return fail(result);
    if (!running_) return fail(error_ == S_OK ? HRESULT_FROM_WIN32(ERROR_OPERATION_ABORTED) : error_.load());
    return true;
  }

  bool running() const { return running_.load(); }
  HRESULT error() const { return error_.load(); }
  std::uint64_t pending_loss() const { return pending_loss_.load(); }

  void stop() {
    running_ = false;
    if (session_ && active_) active_(session_, FALSE);
    if (stream_ && close_stream_) close_stream_(stream_);
    if (session_ && close_session_) close_session_(session_);
    if (monitor_ && uninitialize_) uninitialize_(monitor_);
    stream_ = session_ = monitor_ = nullptr;
    if (module_) FreeLibrary(module_);
    module_ = nullptr;
    callback_ = {};
  }

 private:
  struct SourceList { UINT32 count; const void* sources[1]; };
  using Init = HRESULT (WINAPI*)(UINT32, void*, void**);
  using Close = void (WINAPI*)(void*);
  using Session = HRESULT (WINAPI*)(void*, const wchar_t*, void**);
  using Enumerate = HRESULT (WINAPI*)(void*, int, BOOLEAN, SIZE_T, SIZE_T*, SourceList*);
  using AddSource = HRESULT (WINAPI*)(void*, const void*);
  using AddConstraint = HRESULT (WINAPI*)(void*, const abi::Constraint*);
  using CreateStream = HRESULT (WINAPI*)(void*, const abi::Configuration*, void**);
  using Attach = HRESULT (WINAPI*)(void*, void*);
  using Active = HRESULT (WINAPI*)(void*, BOOLEAN);

  HMODULE module_ = nullptr;
  void *monitor_ = nullptr, *session_ = nullptr, *stream_ = nullptr;
  Init initialize_ = nullptr;
  Close uninitialize_ = nullptr, close_session_ = nullptr, close_stream_ = nullptr;
  Session create_session_ = nullptr;
  Enumerate enumerate_ = nullptr;
  AddSource add_source_ = nullptr;
  AddConstraint add_constraint_ = nullptr;
  CreateStream create_stream_ = nullptr;
  Attach attach_ = nullptr;
  Active active_ = nullptr;
  Callback callback_;
  std::atomic<bool> running_{false};
  std::atomic<HRESULT> error_{S_OK};
  std::atomic<std::uint64_t> pending_loss_{0};

  template <typename T>
  bool load(T& function, const char* name) {
    function = reinterpret_cast<T>(GetProcAddress(module_, name));
    if (function) return true;
    error_ = HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
    return false;
  }
  bool fail(HRESULT result) {
    error_ = result;
    stop();
    return false;
  }

  static void CALLBACK on_event(void* context, const void* info, int kind) noexcept {
    auto& self = *static_cast<Stream*>(context);
    // Stopped or fatal. The documented stop-info reason is a DWORD
    // following a BOOLEAN (with normal Windows structure alignment).
    if (kind == 1 || kind == 2) {
      self.running_ = false;
      if (kind == 2) {
        DWORD reason = ERROR_INTERNAL_ERROR;
        if (info) std::memcpy(&reason, static_cast<const UCHAR*>(info) + sizeof(DWORD), sizeof(reason));
        self.error_ = HRESULT_FROM_WIN32(reason ? reason : ERROR_INTERNAL_ERROR);
      }
    }
  }

  static void CALLBACK on_data(void* context, const abi::Descriptor* descriptor) noexcept {
    auto& self = *static_cast<Stream*>(context);
    if (!descriptor) { ++self.pending_loss_; return; }
    self.pending_loss_ += static_cast<std::uint64_t>(descriptor->missed_write) +
                          descriptor->missed_read;
    if (!descriptor->data || descriptor->metadata_offset > descriptor->size ||
        32 > descriptor->size - descriptor->metadata_offset ||
        descriptor->packet_offset > descriptor->size ||
        descriptor->packet_length > descriptor->size - descriptor->packet_offset) {
      ++self.pending_loss_;
      return;
    }
    abi::Metadata metadata{};
    const auto* data = static_cast<const UCHAR*>(descriptor->data);
    const auto* raw = data + descriptor->metadata_offset;
    std::size_t available = descriptor->size - descriptor->metadata_offset;
    if (descriptor->packet_offset > descriptor->metadata_offset &&
        descriptor->packet_offset - descriptor->metadata_offset < available)
      available = descriptor->packet_offset - descriptor->metadata_offset;
    const auto common_size = sizeof(metadata) < available ? sizeof(metadata) : available;
    std::memcpy(&metadata, raw, common_size);
    // The public reference specifies fields without an SDK header or packing
    // contract. Validate supported Windows packing layouts against FILETIME.
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    const UINT64 current = (static_cast<UINT64>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    UINT64 timestamp = 0;
    UINT16 layout = 0, processor = 0;
    for (const UINT16 offset : {32, 36, 40}) {
      if (available < offset + sizeof(timestamp)) continue;
      UINT64 candidate = 0;
      std::memcpy(&candidate, raw + offset, sizeof(candidate));
      const auto distance = candidate > current ? candidate - current : current - candidate;
      if (distance > 5ULL * 10000000) continue;
      if (layout) { timestamp = UINT64_MAX; layout = 0; break; }
      timestamp = candidate;
      layout = offset;
      std::memcpy(&processor, raw + (offset == 32 ? 30 : 32), sizeof(processor));
    }
    if (!layout) {
      // Preserve a plausible but delayed timestamp so the caller can reject
      // stale packets instead of treating them as newly received.
      constexpr UINT64 year_2000 = 125911584000000000ULL;
      constexpr UINT64 year_2100 = 157469184000000000ULL;
      for (const UINT16 offset : {32, 36, 40}) {
        if (available < offset + sizeof(timestamp)) continue;
        UINT64 candidate = 0;
        std::memcpy(&candidate, raw + offset, sizeof(candidate));
        if (candidate < year_2000 || candidate > year_2100) continue;
        if (layout) { timestamp = UINT64_MAX; layout = 0; break; }
        timestamp = candidate;
        layout = offset;
        std::memcpy(&processor, raw + (offset == 32 ? 30 : 32), sizeof(processor));
      }
    }
    try {
      Packet packet;
      packet.bytes.assign(data + descriptor->packet_offset,
                          data + descriptor->packet_offset + descriptor->packet_length);
      packet.type = metadata.type;
      packet.direction = metadata.direction;
      packet.component = metadata.component;
      packet.edge = metadata.edge;
      packet.processor = processor;
      packet.packet_count = metadata.packet_count;
      packet.appearance_count = metadata.appearance_count;
      packet.group = metadata.group;
      packet.timestamp = timestamp;
      packet.timestamp_layout = layout;
      packet.metadata_offset = descriptor->metadata_offset;
      packet.packet_offset = descriptor->packet_offset;
      packet.data_size = descriptor->size;
      if (available >= 40) std::memcpy(&packet.metadata_tail32, raw + 32, sizeof(UINT64));
      packet.lost = self.pending_loss_.exchange(0);
      self.callback_(std::move(packet));
    } catch (...) {
      // A C callback must never unwind through the Pktmon DLL.
      ++self.pending_loss_;
    }
  }
};

}  // namespace portdog_pktmon
