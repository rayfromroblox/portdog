#include "portdog/collector.hpp"
#include "portdog/events.h"
#include "portdog_events.bpf.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <charconv>
#include <cerrno>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>
#include <unistd.h>

namespace portdog {
namespace {

struct RawSocket {
  std::uint64_t inode;
  std::string protocol;
  std::string family;
  std::string local;
  std::string remote;
  std::string state;
};

struct Owner {
  std::uint32_t pid = 0;
  std::uint32_t count = 0;
  std::uint32_t uid = std::numeric_limits<std::uint32_t>::max();
  std::uint32_t parent_pid = 0;
  std::string process;
  std::string executable;
  std::string parent_process;
  std::string started_at;
  std::uint64_t process_start_ticks = 0;
  std::unordered_set<std::uint32_t> pids;
};

struct ProcessMetadata {
  std::uint32_t uid = std::numeric_limits<std::uint32_t>::max();
  std::uint32_t parent_pid = 0;
  std::string parent_process;
  std::string started_at;
  std::uint64_t process_start_ticks = 0;
};

struct EventProcessDetails {
  bool read = false;
  ProcessMetadata metadata;
  std::string executable;
};

template <typename T>
bool parse_number(const std::string& value, T& output, int base = 10) {
  const auto result = std::from_chars(value.data(), value.data() + value.size(), output, base);
  return result.ec == std::errc{} && result.ptr == value.data() + value.size();
}

bool decode_address(const std::string& value, bool ipv6, unsigned char* bytes) {
  const std::size_t expected = ipv6 ? 32 : 8;
  if (value.size() != expected) {
    return false;
  }

  const std::size_t byte_count = ipv6 ? 16 : 4;
  for (std::size_t i = 0; i < byte_count; ++i) {
    unsigned int byte = 0;
    if (!parse_number(value.substr(i * 2, 2), byte, 16)) {
      return false;
    }
    bytes[i] = static_cast<unsigned char>(byte);
  }

  if (ipv6) {
    for (std::size_t group = 0; group < 16; group += 4) {
      std::swap(bytes[group], bytes[group + 3]);
      std::swap(bytes[group + 1], bytes[group + 2]);
    }
  } else {
    std::swap(bytes[0], bytes[3]);
    std::swap(bytes[1], bytes[2]);
  }
  return true;
}

std::string endpoint(const std::string& value, bool ipv6) {
  const auto separator = value.rfind(':');
  if (separator == std::string::npos) {
    return "?";
  }

  std::uint32_t port = 0;
  if (!parse_number(value.substr(separator + 1), port, 16)) {
    return "?";
  }

  unsigned char bytes[16] = {};
  if (!decode_address(value.substr(0, separator), ipv6, bytes)) {
    return "?";
  }

  const auto byte_count = ipv6 ? 16 : 4;
  const bool wildcard = port == 0;
  bool all_zero = true;
  for (int i = 0; i < byte_count; ++i) {
    all_zero = all_zero && bytes[i] == 0;
  }
  if (wildcard && all_zero) {
    return "*";
  }

  char address[INET6_ADDRSTRLEN] = {};
  const int family = ipv6 ? AF_INET6 : AF_INET;
  if (inet_ntop(family, bytes, address, sizeof(address)) == nullptr) {
    return "?";
  }

  const auto port_text = std::to_string(port);
  if (ipv6) {
    return "[" + std::string(address) + "]:" + port_text;
  }
  return std::string(address) + ":" + port_text;
}

std::string tcp_state_name(unsigned int state) {
  switch (state) {
    case 0x01: return "ESTABLISHED";
    case 0x02: return "SYN_SENT";
    case 0x03: return "SYN_RECV";
    case 0x04: return "FIN_WAIT1";
    case 0x05: return "FIN_WAIT2";
    case 0x06: return "TIME_WAIT";
    case 0x07: return "CLOSED";
    case 0x08: return "CLOSE_WAIT";
    case 0x09: return "LAST_ACK";
    case 0x0a: return "LISTEN";
    case 0x0b: return "CLOSING";
    default: return "UNKNOWN";
  }
}

std::string tcp_state(const std::string& value) {
  unsigned int state = 0;
  if (!parse_number(value, state, 16)) {
    return "?";
  }
  return tcp_state_name(state);
}

bool read_table(const char* path,
                const char* protocol,
                bool ipv6,
                std::vector<RawSocket>& sockets) {
  std::ifstream input(path);
  if (!input) {
    return false;
  }

  std::string line;
  std::getline(input, line);
  while (std::getline(input, line)) {
    std::istringstream row(line);
    std::vector<std::string> columns;
    for (std::string column; row >> column;) {
      columns.push_back(std::move(column));
    }
    if (columns.size() < 10) {
      continue;
    }

    std::uint64_t inode = 0;
    if (!parse_number(columns[9], inode)) {
      continue;
    }

    sockets.push_back(RawSocket{
        inode,
        protocol,
        ipv6 ? "IPv6" : "IPv4",
        endpoint(columns[1], ipv6),
        endpoint(columns[2], ipv6),
        protocol == std::string("TCP") ? tcp_state(columns[3]) : "N/A",
    });
  }
  return true;
}

bool parse_socket_link(const std::filesystem::path& link, std::uint64_t& inode) {
  constexpr char prefix[] = "socket:[";
  const auto value = link.string();
  if (value.compare(0, sizeof(prefix) - 1, prefix) != 0 || value.back() != ']') {
    return false;
  }
  const auto socket_inode = value.substr(sizeof(prefix) - 1, value.size() - sizeof(prefix));
  return parse_number(socket_inode, inode);
}

bool process_id(const std::string& name, std::uint32_t& pid) {
  return !name.empty() && parse_number(name, pid);
}

std::uint32_t process_uid(const std::filesystem::path& process_path) {
  std::ifstream input(process_path / "status");
  std::string line;
  while (std::getline(input, line)) {
    if (line.compare(0, 4, "Uid:") == 0) {
      std::istringstream values(line.substr(4));
      std::uint32_t real_uid = 0;
      std::uint32_t effective_uid = 0;
      if (values >> real_uid >> effective_uid) {
        return effective_uid;
      }
      return std::numeric_limits<std::uint32_t>::max();
    }
  }
  return std::numeric_limits<std::uint32_t>::max();
}

std::uint64_t boot_time_seconds() {
  static const std::uint64_t value = [] {
    std::ifstream input("/proc/stat");
    for (std::string line; std::getline(input, line);) {
      std::istringstream fields(line);
      std::string key;
      std::uint64_t seconds = 0;
      if (fields >> key >> seconds && key == "btime") {
        return seconds;
      }
    }
    return std::uint64_t{0};
  }();
  return value;
}

long clock_ticks_per_second() {
  static const long value = sysconf(_SC_CLK_TCK);
  return value;
}

std::uint64_t process_start_monotonic_ns(std::uint64_t start_ticks) {
  const auto ticks_per_second = clock_ticks_per_second();
  if (ticks_per_second <= 0) {
    return 0;
  }
  const auto ticks = static_cast<std::uint64_t>(ticks_per_second);
  return (start_ticks / ticks) * 1000000000ULL +
         (start_ticks % ticks) * 1000000000ULL / ticks;
}

std::string process_start_time(std::uint64_t start_ticks) {
  const long ticks_per_second = clock_ticks_per_second();
  const auto boot_time = boot_time_seconds();
  if (ticks_per_second <= 0 || boot_time == 0) {
    return "";
  }

  const auto start_seconds = boot_time + start_ticks / static_cast<std::uint64_t>(ticks_per_second);
  const auto timestamp = static_cast<std::time_t>(start_seconds);
  std::tm utc = {};
  if (gmtime_r(&timestamp, &utc) == nullptr) {
    return "";
  }

  char formatted[32] = {};
  if (std::strftime(formatted, sizeof(formatted), "%Y-%m-%d %H:%M:%S UTC", &utc) == 0) {
    return "";
  }
  return formatted;
}

void read_process_metadata(const std::filesystem::path& process_path, ProcessMetadata& metadata) {
  metadata.uid = process_uid(process_path);

  std::ifstream input(process_path / "stat");
  std::string line;
  if (!std::getline(input, line)) {
    return;
  }

  const auto comm_end = line.rfind(')');
  if (comm_end == std::string::npos) {
    return;
  }

  std::istringstream fields(line.substr(comm_end + 1));
  char state = 0;
  if (!(fields >> state >> metadata.parent_pid)) {
    metadata.parent_pid = 0;
    return;
  }

  std::string ignored;
  for (int field = 5; field <= 21; ++field) {
    if (!(fields >> ignored)) {
      metadata.parent_pid = 0;
      return;
    }
  }

  if (fields >> metadata.process_start_ticks) {
    metadata.started_at = process_start_time(metadata.process_start_ticks);
  }

  if (metadata.parent_pid != 0) {
    std::ifstream parent_comm(std::filesystem::path("/proc") /
                              std::to_string(metadata.parent_pid) / "comm");
    std::getline(parent_comm, metadata.parent_process);
  }
}

std::unordered_map<std::uint64_t, Owner> find_owners() {
  std::unordered_map<std::uint64_t, Owner> owners;
  std::error_code proc_error;
  std::filesystem::directory_iterator process_it("/proc", proc_error);
  const std::filesystem::directory_iterator end;
  while (!proc_error && process_it != end) {
    const auto process_entry = *process_it;
    process_it.increment(proc_error);

    std::uint32_t pid = 0;
    if (!process_id(process_entry.path().filename().string(), pid)) {
      proc_error.clear();
      continue;
    }

    std::ifstream comm(process_entry.path() / "comm");
    std::string name;
    std::getline(comm, name);
    if (name.empty()) {
      name = "unknown process";
    }
    ProcessMetadata metadata;
    bool metadata_read = false;
    std::error_code fd_error;
    std::filesystem::directory_iterator fd_it(process_entry.path() / "fd", fd_error);
    while (!fd_error && fd_it != end) {
      const auto fd_entry = *fd_it;
      fd_it.increment(fd_error);
      std::error_code link_error;
      const auto target = std::filesystem::read_symlink(fd_entry.path(), link_error);
      if (link_error) {
        fd_error.clear();
        continue;
      }

      std::uint64_t inode = 0;
      if (parse_socket_link(target, inode)) {
        auto& owner = owners[inode];
        if (owner.pids.insert(pid).second) {
          if (owner.pid == 0) {
            if (!metadata_read) {
              read_process_metadata(process_entry.path(), metadata);
              metadata_read = true;
            }
            owner.pid = pid;
            owner.uid = metadata.uid;
            owner.parent_pid = metadata.parent_pid;
            owner.parent_process = metadata.parent_process;
            owner.started_at = metadata.started_at;
            owner.process_start_ticks = metadata.process_start_ticks;
            owner.process = name;
            std::error_code exe_error;
            const auto executable = std::filesystem::read_symlink(
                process_entry.path() / "exe", exe_error);
            if (!exe_error) {
              owner.executable = executable.string();
            }
          }
          ++owner.count;
        }
      }
      fd_error.clear();
    }
    proc_error.clear();
  }
  return owners;
}

struct EventMonitor {
  bool attempted = false;
  std::string error;
  std::string coverage;
  bpf_object* object = nullptr;
  ring_buffer* ring = nullptr;
  int lost_map_fd = -1;
  bool tcp_state_attached = false;
  std::uint64_t local_dropped = 0;
  std::vector<bpf_link*> links;
  std::vector<portdog_event> pending;

  ~EventMonitor() {
    if (ring != nullptr) {
      ring_buffer__free(ring);
    }
    for (auto* link : links) {
      bpf_link__destroy(link);
    }
    if (object != nullptr) {
      bpf_object__close(object);
    }
  }
};

int discard_libbpf_logs(enum libbpf_print_level, const char*, va_list) {
  return 0;
}

EventMonitor& event_monitor() {
  static EventMonitor monitor;
  return monitor;
}

int receive_event(void* context, void* data, std::size_t size) {
  auto* monitor = static_cast<EventMonitor*>(context);
  if (size != sizeof(portdog_event) || monitor->pending.size() >= 4096) {
    ++monitor->local_dropped;
    return 0;
  }
  monitor->pending.push_back(*static_cast<const portdog_event*>(data));
  return 0;
}

void close_event_capture(EventMonitor& monitor) {
  if (monitor.ring != nullptr) {
    ring_buffer__free(monitor.ring);
    monitor.ring = nullptr;
  }
  for (auto* link : monitor.links) {
    bpf_link__destroy(link);
  }
  monitor.links.clear();
  if (monitor.object != nullptr) {
    bpf_object__close(monitor.object);
    monitor.object = nullptr;
  }
  monitor.lost_map_fd = -1;
  monitor.tcp_state_attached = false;
}

std::string bpf_error_message(long code) {
  return std::strerror(code < 0 ? -code : code);
}

std::int64_t monotonic_to_epoch_offset_ms() {
  timespec monotonic = {};
  timespec realtime = {};
  if (clock_gettime(CLOCK_MONOTONIC, &monotonic) != 0 ||
      clock_gettime(CLOCK_REALTIME, &realtime) != 0) {
    return 0;
  }
  const auto monotonic_ms = static_cast<std::int64_t>(monotonic.tv_sec) * 1000 +
                            monotonic.tv_nsec / 1000000;
  const auto realtime_ms = static_cast<std::int64_t>(realtime.tv_sec) * 1000 +
                           realtime.tv_nsec / 1000000;
  return realtime_ms - monotonic_ms;
}

std::string format_event_time(std::uint64_t timestamp_ns, std::int64_t epoch_offset_ms) {
  const auto epoch_ms = static_cast<std::int64_t>(timestamp_ns / 1000000) + epoch_offset_ms;
  const auto seconds = static_cast<std::time_t>(epoch_ms / 1000);
  std::tm local = {};
  if (localtime_r(&seconds, &local) == nullptr) {
    return "unknown time";
  }
  char formatted[32] = {};
  if (std::strftime(formatted, sizeof(formatted), "%Y-%m-%d %H:%M:%S", &local) == 0) {
    return "unknown time";
  }
  char result[48] = {};
  std::snprintf(result, sizeof(result), "%s.%03lld", formatted,
                static_cast<long long>(epoch_ms % 1000));
  return result;
}

std::string protocol_name(std::uint16_t protocol) {
  switch (protocol) {
    case 6: return "TCP";
    case 17: return "UDP";
    case 132: return "SCTP";
    case 0: return "unknown";
    default: return "protocol " + std::to_string(protocol);
  }
}

std::string format_event_ip(const std::uint8_t* bytes, bool ipv6) {
  char address[INET6_ADDRSTRLEN] = {};
  if (inet_ntop(ipv6 ? AF_INET6 : AF_INET, bytes, address, sizeof(address)) == nullptr) {
    return "?";
  }
  return address;
}

std::string format_event_address(const std::uint8_t* bytes, bool ipv6, std::uint16_t port) {
  const std::size_t byte_count = ipv6 ? 16 : 4;
  bool all_zero = true;
  for (std::size_t i = 0; i < byte_count; ++i) {
    all_zero = all_zero && bytes[i] == 0;
  }
  if (port == 0 && all_zero) {
    return "*";
  }

  const auto address = format_event_ip(bytes, ipv6);
  if (ipv6) {
    return "[" + address + "]:" + std::to_string(port);
  }
  return address + ":" + std::to_string(port);
}

std::string safe_domain_name(const char* value, std::size_t length) {
  constexpr char hex[] = "0123456789abcdef";
  std::string safe;
  safe.reserve(length);
  for (std::size_t i = 0; i < length; ++i) {
    const auto byte = static_cast<unsigned char>(value[i]);
    if ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
        (byte >= '0' && byte <= '9') || byte == '-' || byte == '_' || byte == '.') {
      safe.push_back(static_cast<char>(byte));
    } else {
      safe.push_back('\\');
      safe.push_back('x');
      safe.push_back(hex[byte >> 4]);
      safe.push_back(hex[byte & 0x0f]);
    }
  }
  return safe;
}

std::string event_kind(std::uint32_t kind) {
  switch (kind) {
    case PORTDOG_EVENT_CONNECT: return "CONNECT ATTEMPT";
    case PORTDOG_EVENT_SENDTO: return "SENDTO";
    case PORTDOG_EVENT_TCP_STATE: return "TCP STATE";
    case PORTDOG_EVENT_CLOSE: return "SOCKET CLOSE REQUEST";
    case PORTDOG_EVENT_DNS_QUERY: return "DNS QUERY";
    case PORTDOG_EVENT_DNS_ANSWER: return "DNS RESPONSE";
    default: return "NETWORK EVENT";
  }
}

std::string event_state(const portdog_event& event) {
  if (event.kind == PORTDOG_EVENT_TCP_STATE) {
    return tcp_state_name(event.old_state) + " -> " + tcp_state_name(event.new_state);
  }
  if (event.kind == PORTDOG_EVENT_CONNECT) {
    return "attempt";
  }
  if (event.kind == PORTDOG_EVENT_SENDTO) {
    return "send attempt";
  }
  if (event.kind == PORTDOG_EVENT_CLOSE) {
    return "close requested";
  }
  if (event.kind == PORTDOG_EVENT_DNS_QUERY) {
    return "DNS query observed";
  }
  if (event.kind == PORTDOG_EVENT_DNS_ANSWER) {
    return "DNS response observed";
  }
  return "observed";
}

std::string event_direction(const portdog_event& event) {
  if (event.kind == PORTDOG_EVENT_CONNECT || event.kind == PORTDOG_EVENT_SENDTO ||
      event.kind == PORTDOG_EVENT_DNS_QUERY) {
    return "egress";
  }
  if (event.kind == PORTDOG_EVENT_TCP_STATE && event.new_state == 0x02) {
    return "egress";
  }
  if (event.kind == PORTDOG_EVENT_TCP_STATE && event.new_state == 0x03) {
    return "ingress";
  }
  if (event.kind == PORTDOG_EVENT_DNS_ANSWER) {
    return "ingress";
  }
  return "unknown";
}

}  // namespace

Snapshot collect_sockets() {
  Snapshot snapshot;
  std::vector<RawSocket> sockets;
  const bool read_tcp4 = read_table("/proc/net/tcp", "TCP", false, sockets);
  const bool read_tcp6 = read_table("/proc/net/tcp6", "TCP", true, sockets);
  const bool read_udp4 = read_table("/proc/net/udp", "UDP", false, sockets);
  const bool read_udp6 = read_table("/proc/net/udp6", "UDP", true, sockets);

  if (!read_tcp4 && !read_tcp6 && !read_udp4 && !read_udp6) {
    snapshot.error = rust::String(
        "Could not read socket tables from /proc/net; check that procfs is mounted and accessible.");
    return snapshot;
  }

  const auto owners = find_owners();
  for (const auto& socket : sockets) {
    SocketRecord row;
    row.protocol = rust::String(socket.protocol);
    row.family = rust::String(socket.family);
    row.local = rust::String(socket.local);
    row.remote = rust::String(socket.remote);
    row.state = rust::String(socket.state);
    row.pid = 0;
    row.process = rust::String("unattributed");
    row.executable = rust::String("");
    row.uid = std::numeric_limits<std::uint32_t>::max();
    row.parent_pid = 0;
    row.parent_process = rust::String("");
    row.started_at = rust::String("");
    row.process_start_ticks = 0;
    row.owner_count = 0;

    const auto owner = owners.find(socket.inode);
    if (owner != owners.end()) {
      row.pid = owner->second.pid;
      row.process = rust::String(owner->second.process);
      row.executable = rust::String(owner->second.executable);
      row.uid = owner->second.uid;
      row.parent_pid = owner->second.parent_pid;
      row.parent_process = rust::String(owner->second.parent_process);
      row.started_at = rust::String(owner->second.started_at);
      row.process_start_ticks = owner->second.process_start_ticks;
      row.owner_count = owner->second.count;
    }
    snapshot.sockets.push_back(std::move(row));
  }

  return snapshot;
}

rust::String start_event_capture() {
  auto& monitor = event_monitor();
  if (monitor.attempted) {
    return rust::String(monitor.error);
  }
  monitor.attempted = true;

  libbpf_set_print(discard_libbpf_logs);
  bpf_object_open_opts options = {};
  options.sz = sizeof(options);
  monitor.object = bpf_object__open_mem(PORTDOG_BPF_OBJECT, PORTDOG_BPF_OBJECT_SIZE, &options);
  const long open_error = libbpf_get_error(monitor.object);
  if (open_error != 0 || monitor.object == nullptr) {
    monitor.object = nullptr;
    monitor.error = "Could not open the Linux event collector: " + bpf_error_message(open_error);
    return rust::String(monitor.error);
  }

  const int load_error = bpf_object__load(monitor.object);
  if (load_error != 0) {
    if (load_error == -EPERM || load_error == -EACCES) {
      monitor.error = "Linux event capture needs root or CAP_BPF and CAP_PERFMON: " +
                      bpf_error_message(load_error);
    } else {
      monitor.error = "Could not load Linux event programs: " + bpf_error_message(load_error);
    }
    close_event_capture(monitor);
    return rust::String(monitor.error);
  }

  auto* events_map = bpf_object__find_map_by_name(monitor.object, "events");
  auto* lost_map = bpf_object__find_map_by_name(monitor.object, "events_lost");
  if (events_map == nullptr || lost_map == nullptr) {
    monitor.error = "Linux event collector is missing its ring buffer maps.";
    close_event_capture(monitor);
    return rust::String(monitor.error);
  }

  monitor.lost_map_fd = bpf_map__fd(lost_map);
  monitor.ring = ring_buffer__new(
      bpf_map__fd(events_map), receive_event, &monitor, nullptr);
  const long ring_error = libbpf_get_error(monitor.ring);
  if (ring_error != 0 || monitor.ring == nullptr) {
    monitor.ring = nullptr;
    monitor.error = "Could not create the Linux event buffer: " + bpf_error_message(ring_error);
    close_event_capture(monitor);
    return rust::String(monitor.error);
  }

  std::unordered_set<std::string> attached;
  for (bpf_program* program = nullptr;
       (program = bpf_object__next_program(monitor.object, program)) != nullptr;) {
    const char* raw_section = bpf_program__section_name(program);
    if (raw_section == nullptr) {
      continue;
    }
    const std::string_view section(raw_section);
    constexpr std::string_view prefix("tracepoint/");
    if (section.compare(0, prefix.size(), prefix) != 0) {
      continue;
    }
    const auto separator = section.find('/', prefix.size());
    if (separator == std::string_view::npos) {
      continue;
    }

    const auto category = std::string(section.substr(prefix.size(), separator - prefix.size()));
    const auto event = std::string(section.substr(separator + 1));
    bpf_link* link = bpf_program__attach_tracepoint(program, category.c_str(), event.c_str());
    const long attach_error = libbpf_get_error(link);
    if (attach_error != 0 || link == nullptr) {
      if (std::string_view(bpf_program__name(program)) == "on_tcp_state") {
        continue;
      }
      monitor.error = "Could not attach Linux event source " + category + ":" + event +
                      ": " + bpf_error_message(attach_error);
      close_event_capture(monitor);
      return rust::String(monitor.error);
    }
    monitor.links.push_back(link);
    attached.insert(bpf_program__name(program));
    if (std::string_view(bpf_program__name(program)) == "on_tcp_state") {
      monitor.tcp_state_attached = true;
    }
  }

  constexpr const char* required_programs[] = {
      "on_socket", "on_socket_result", "on_connect", "on_sendto", "on_recvfrom",
      "on_recvfrom_result", "on_close"};
  for (const auto* program : required_programs) {
    if (attached.find(program) == attached.end()) {
      monitor.error = std::string("Linux event collector could not attach ") + program + ".";
      close_event_capture(monitor);
      return rust::String(monitor.error);
    }
  }

  monitor.coverage = monitor.tcp_state_attached
                         ? "Connect, sendto, DNS, close requests, and TCP state events are active."
                         : "Connect, sendto, DNS, and close request events are active; TCP state events are unavailable on this kernel.";
  return rust::String("");
}

EventBatch poll_event_capture() {
  auto& monitor = event_monitor();
  EventBatch batch;
  batch.error = rust::String(monitor.error);
  batch.coverage = rust::String(monitor.coverage);

  if (monitor.ring == nullptr) {
    return batch;
  }

  const int poll_result = ring_buffer__poll(monitor.ring, 0);
  if (poll_result < 0 && poll_result != -EINTR) {
    monitor.error = "Linux event capture stopped: " + bpf_error_message(poll_result);
    batch.error = rust::String(monitor.error);
  }

  __u32 lost_key = 0;
  __u64 kernel_dropped = 0;
  if (monitor.lost_map_fd >= 0) {
    bpf_map_lookup_elem(monitor.lost_map_fd, &lost_key, &kernel_dropped);
  }
  batch.dropped = kernel_dropped + monitor.local_dropped;

  const auto epoch_offset_ms = monotonic_to_epoch_offset_ms();
  std::unordered_map<std::uint32_t, EventProcessDetails> process_details;
  for (const auto& observed : monitor.pending) {
    ConnectionEvent event;
    event.timestamp = rust::String(format_event_time(observed.timestamp_ns, epoch_offset_ms));
    const auto event_epoch_ms = static_cast<std::int64_t>(observed.timestamp_ns / 1000000) +
                                epoch_offset_ms;
    event.timestamp_ms = event_epoch_ms > 0 ? static_cast<std::uint64_t>(event_epoch_ms) : 0;
    event.kind = rust::String(event_kind(observed.kind));
    event.source = rust::String(observed.kind == PORTDOG_EVENT_TCP_STATE
                                    ? "sock:inet_sock_set_state"
                                    : observed.kind == PORTDOG_EVENT_CONNECT
                                          ? "sys_enter_connect"
                                          : observed.kind == PORTDOG_EVENT_SENDTO
                                                ? "sys_enter_sendto"
                                                : observed.kind == PORTDOG_EVENT_DNS_QUERY
                                                      ? "sys_enter_sendto (DNS)"
                                                      : observed.kind == PORTDOG_EVENT_DNS_ANSWER
                                                            ? "sys_exit_recvfrom (DNS)"
                                                : "sys_enter_close");
    event.direction = rust::String(event_direction(observed));
    event.protocol = rust::String(protocol_name(observed.protocol));
    event.family = rust::String(observed.family == AF_INET
                                    ? "IPv4"
                                    : observed.family == AF_INET6 ? "IPv6" : "unknown");
    const bool kernel_state = observed.kind == PORTDOG_EVENT_TCP_STATE;
    event.local = rust::String(kernel_state
                                   ? format_event_address(observed.local, observed.family == AF_INET6,
                                                          observed.local_port)
                                   : "unknown");
    event.remote = rust::String(format_event_address(observed.remote,
                                                      observed.family == AF_INET6,
                                                      observed.remote_port));
    event.remote_ip = rust::String(
        format_event_ip(observed.remote, observed.family == AF_INET6));
    const auto domain_length = strnlen(observed.domain, sizeof(observed.domain));
    event.domain = rust::String(safe_domain_name(observed.domain, domain_length));
    event.resolved_ip = rust::String(
        observed.resolved_family == AF_INET || observed.resolved_family == AF_INET6
            ? format_event_ip(observed.resolved_ip, observed.resolved_family == AF_INET6)
            : "");
    event.dns_ttl = observed.dns_ttl;
    event.state = rust::String(event_state(observed));
    event.pid = observed.pid;
    event.uid = observed.uid;
    event.fd = observed.fd;

    const auto comm_length = strnlen(observed.comm, sizeof(observed.comm));
    std::string process(observed.comm, comm_length);
    if (observed.pid != 0) {
      auto& details = process_details[observed.pid];
      if (!details.read) {
        const auto process_path = std::filesystem::path("/proc") / std::to_string(observed.pid);
        read_process_metadata(process_path, details.metadata);
        std::error_code exe_error;
        const auto executable = std::filesystem::read_symlink(process_path / "exe", exe_error);
        if (!exe_error) {
          details.executable = executable.string();
        }
        details.read = true;
      }
      const long ticks_per_second = clock_ticks_per_second();
      const auto process_start_ns =
          process_start_monotonic_ns(details.metadata.process_start_ticks);
      const auto tick_tolerance_ns = ticks_per_second > 0
                                        ? 1000000000ULL /
                                              static_cast<std::uint64_t>(ticks_per_second)
                                        : 0;
      const bool process_identity_matches_event =
          details.metadata.process_start_ticks != 0 && process_start_ns != 0 &&
          observed.timestamp_ns + tick_tolerance_ns >= process_start_ns;
      if (process_identity_matches_event) {
        event.parent_pid = details.metadata.parent_pid;
        event.parent_process = rust::String(details.metadata.parent_process);
        event.started_at = rust::String(details.metadata.started_at);
        event.process_start_ticks = details.metadata.process_start_ticks;
        event.executable = rust::String(details.executable);
      }
      if (process.empty()) {
        std::ifstream comm(std::filesystem::path("/proc") /
                           std::to_string(observed.pid) / "comm");
        std::getline(comm, process);
      }
    }
    event.process = rust::String(process.empty() ? "unknown process" : process);
    batch.events.push_back(std::move(event));
  }
  monitor.pending.clear();
  return batch;
}

}  // namespace portdog
