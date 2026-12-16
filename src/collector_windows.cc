#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0602
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <tdh.h>

#include "dns_capture_windows.hpp"
#include "portdog/collector.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <cwchar>
#include <cwctype>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace portdog {
namespace {

constexpr std::uint32_t kUnknownUid = std::numeric_limits<std::uint32_t>::max();
constexpr std::size_t kEventQueueLimit = 4096;
constexpr std::uint32_t kSocketStateSampleMs = 400;

constexpr GUID kTcpIpGuid = {
    0x9a280ac0, 0xc8e0, 0x11d1, {0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2}};
constexpr GUID kUdpIpGuid = {
    0xbf3a50c5, 0xa9c9, 0x4988, {0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80}};
constexpr GUID kDnsClientGuid = {
    0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};
constexpr GUID kWinsockAfdGuid = {
    0xe53c6823, 0x7bb8, 0x44bb, {0x90, 0xdc, 0x3f, 0x86, 0x09, 0x0d, 0x48, 0xa6}};

struct RawSocket {
  std::string protocol;
  std::string family;
  std::string local;
  std::string remote;
  std::string state;
  DWORD pid = 0;
};

struct ProcessInfo {
  std::string name;
  std::string executable;
  DWORD parent_pid = 0;
  std::string parent_name;
  std::string started_at;
  std::uint64_t creation_filetime = 0;
};

struct ObservedEvent {
  std::uint64_t timestamp_filetime = 0;
  std::uint64_t process_creation = 0;
  std::string kind;
  std::string source;
  std::string direction;
  std::string protocol;
  std::string family;
  std::string local;
  std::string remote;
  std::string state;
  DWORD pid = 0;
  std::string remote_ip;
  std::string domain;
  std::string resolved_ip;
  std::uint32_t dns_ttl = 0;
};

struct TraceSession {
  std::wstring name;
  TRACEHANDLE controller = 0;
  PROCESSTRACE_HANDLE consumer = INVALID_PROCESSTRACE_HANDLE;
  std::thread consumer_thread;
};

std::once_flag winsock_once;
int winsock_startup_error = 0;

void ensure_winsock() {
  std::call_once(winsock_once, [] {
    WSADATA data = {};
    winsock_startup_error = WSAStartup(MAKEWORD(2, 2), &data);
  });
}

std::string utf8(const std::wstring& value) {
  if (value.empty()) {
    return "";
  }
  const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                       static_cast<int>(value.size()), nullptr, 0,
                                       nullptr, nullptr);
  if (size <= 0) {
    return "";
  }
  std::string output(static_cast<std::size_t>(size), '\0');
  if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                          static_cast<int>(value.size()), output.data(), size,
                          nullptr, nullptr) != size) {
    return "";
  }
  return output;
}

std::string rust_string(const rust::String& value) {
  return std::string(value.data(), value.size());
}

std::string win32_message(DWORD code) {
  wchar_t* message = nullptr;
  const DWORD length = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER |
                                          FORMAT_MESSAGE_FROM_SYSTEM |
                                          FORMAT_MESSAGE_IGNORE_INSERTS,
                                      nullptr, code, 0,
                                      reinterpret_cast<wchar_t*>(&message), 0, nullptr);
  std::string result = length == 0 ? "Windows error " + std::to_string(code)
                                  : utf8(std::wstring(message, length));
  if (message != nullptr) {
    LocalFree(message);
  }
  while (!result.empty() && (result.back() == '\r' || result.back() == '\n' ||
                             result.back() == ' ')) {
    result.pop_back();
  }
  return result;
}

std::string ipv4_text(DWORD network_address) {
  ensure_winsock();
  if (winsock_startup_error != 0) {
    return "?";
  }
  IN_ADDR address = {};
  address.S_un.S_addr = network_address;
  char output[INET_ADDRSTRLEN] = {};
  return InetNtopA(AF_INET, &address, output, sizeof(output)) == nullptr ? "?" : output;
}

std::string ipv4_bytes_text(const std::uint8_t* bytes) {
  DWORD address = 0;
  std::memcpy(&address, bytes, sizeof(address));
  return ipv4_text(address);
}

std::string ipv6_text(const UCHAR* bytes, DWORD scope_id = 0) {
  ensure_winsock();
  if (winsock_startup_error != 0) {
    return "?";
  }
  IN6_ADDR address = {};
  std::memcpy(&address, bytes, sizeof(address));
  char output[INET6_ADDRSTRLEN] = {};
  if (InetNtopA(AF_INET6, &address, output, sizeof(output)) == nullptr) {
    return "?";
  }
  std::string result(output);
  if (scope_id != 0) {
    result += "%" + std::to_string(scope_id);
  }
  return result;
}

std::string endpoint4(DWORD address, DWORD port_value) {
  const auto port = ntohs(static_cast<u_short>(port_value));
  if (address == 0 && port == 0) {
    return "*";
  }
  return ipv4_text(address) + ":" + std::to_string(port);
}

std::string endpoint6(const UCHAR* address, DWORD scope_id, DWORD port_value) {
  const auto port = ntohs(static_cast<u_short>(port_value));
  bool all_zero = true;
  for (std::size_t i = 0; i < 16; ++i) {
    all_zero = all_zero && address[i] == 0;
  }
  if (all_zero && port == 0) {
    return "*";
  }
  return "[" + ipv6_text(address, scope_id) + "]:" + std::to_string(port);
}

std::string tcp_state(DWORD state) {
  switch (state) {
    case MIB_TCP_STATE_CLOSED: return "CLOSED";
    case MIB_TCP_STATE_LISTEN: return "LISTEN";
    case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
    case MIB_TCP_STATE_SYN_RCVD: return "SYN_RECV";
    case MIB_TCP_STATE_ESTAB: return "ESTABLISHED";
    case MIB_TCP_STATE_FIN_WAIT1: return "FIN_WAIT1";
    case MIB_TCP_STATE_FIN_WAIT2: return "FIN_WAIT2";
    case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
    case MIB_TCP_STATE_CLOSING: return "CLOSING";
    case MIB_TCP_STATE_LAST_ACK: return "LAST_ACK";
    case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
    case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
    default: return "UNKNOWN";
  }
}

template <typename Query, typename Decode>
bool read_ip_helper_table(Query query, Decode decode, std::vector<RawSocket>& sockets,
                          DWORD& failure) {
  DWORD required = 0;
  DWORD status = query(nullptr, &required);
  if (status != ERROR_INSUFFICIENT_BUFFER && status != NO_ERROR && status != ERROR_NO_DATA) {
    failure = status;
    return false;
  }
  if (status == ERROR_NO_DATA || required == 0) {
    return true;
  }

  for (int attempt = 0; attempt < 4; ++attempt) {
    std::vector<std::uint8_t> buffer(required);
    status = query(buffer.data(), &required);
    if (status == ERROR_INSUFFICIENT_BUFFER) {
      continue;
    }
    if (status == ERROR_NO_DATA) {
      return true;
    }
    if (status != NO_ERROR) {
      failure = status;
      return false;
    }
    decode(buffer.data(), sockets);
    return true;
  }
  failure = ERROR_INSUFFICIENT_BUFFER;
  return false;
}

bool read_tcp4(std::vector<RawSocket>& sockets, DWORD& failure) {
  const auto query = [](PVOID table, PDWORD size) {
    return GetExtendedTcpTable(table, size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
  };
  const auto decode = [](PVOID data, std::vector<RawSocket>& output) {
    const auto* table = static_cast<const MIB_TCPTABLE_OWNER_PID*>(data);
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
      const auto& row = table->table[i];
      output.push_back(RawSocket{"TCP", "IPv4", endpoint4(row.dwLocalAddr, row.dwLocalPort),
                                 endpoint4(row.dwRemoteAddr, row.dwRemotePort),
                                 tcp_state(row.dwState), row.dwOwningPid});
    }
  };
  return read_ip_helper_table(query, decode, sockets, failure);
}

bool read_tcp6(std::vector<RawSocket>& sockets, DWORD& failure) {
  const auto query = [](PVOID table, PDWORD size) {
    return GetExtendedTcpTable(table, size, FALSE, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
  };
  const auto decode = [](PVOID data, std::vector<RawSocket>& output) {
    const auto* table = static_cast<const MIB_TCP6TABLE_OWNER_PID*>(data);
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
      const auto& row = table->table[i];
      output.push_back(RawSocket{"TCP", "IPv6",
                                 endpoint6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort),
                                 endpoint6(row.ucRemoteAddr, row.dwRemoteScopeId, row.dwRemotePort),
                                 tcp_state(row.dwState), row.dwOwningPid});
    }
  };
  return read_ip_helper_table(query, decode, sockets, failure);
}

bool read_udp4(std::vector<RawSocket>& sockets, DWORD& failure) {
  const auto query = [](PVOID table, PDWORD size) {
    return GetExtendedUdpTable(table, size, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
  };
  const auto decode = [](PVOID data, std::vector<RawSocket>& output) {
    const auto* table = static_cast<const MIB_UDPTABLE_OWNER_PID*>(data);
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
      const auto& row = table->table[i];
      output.push_back(RawSocket{"UDP", "IPv4", endpoint4(row.dwLocalAddr, row.dwLocalPort),
                                 "unknown", "N/A", row.dwOwningPid});
    }
  };
  return read_ip_helper_table(query, decode, sockets, failure);
}

bool read_udp6(std::vector<RawSocket>& sockets, DWORD& failure) {
  const auto query = [](PVOID table, PDWORD size) {
    return GetExtendedUdpTable(table, size, FALSE, AF_INET6, UDP_TABLE_OWNER_PID, 0);
  };
  const auto decode = [](PVOID data, std::vector<RawSocket>& output) {
    const auto* table = static_cast<const MIB_UDP6TABLE_OWNER_PID*>(data);
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
      const auto& row = table->table[i];
      output.push_back(RawSocket{"UDP", "IPv6",
                                 endpoint6(row.ucLocalAddr, row.dwLocalScopeId, row.dwLocalPort),
                                 "unknown", "N/A", row.dwOwningPid});
    }
  };
  return read_ip_helper_table(query, decode, sockets, failure);
}

std::unordered_map<DWORD, DWORD> parent_process_ids() {
  std::unordered_map<DWORD, DWORD> parents;
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE) {
    return parents;
  }
  PROCESSENTRY32W entry = {};
  entry.dwSize = sizeof(entry);
  if (Process32FirstW(snapshot, &entry)) {
    do {
      parents.emplace(entry.th32ProcessID, entry.th32ParentProcessID);
    } while (Process32NextW(snapshot, &entry));
  }
  CloseHandle(snapshot);
  return parents;
}

std::unordered_map<DWORD, std::string> process_names() {
  std::unordered_map<DWORD, std::string> names;
  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE) {
    return names;
  }
  PROCESSENTRY32W entry = {};
  entry.dwSize = sizeof(entry);
  if (Process32FirstW(snapshot, &entry)) {
    do {
      names.emplace(entry.th32ProcessID, utf8(entry.szExeFile));
    } while (Process32NextW(snapshot, &entry));
  }
  CloseHandle(snapshot);
  return names;
}

std::string filetime_text(const FILETIME& filetime) {
  SYSTEMTIME utc = {};
  if (!FileTimeToSystemTime(&filetime, &utc)) {
    return "";
  }
  wchar_t formatted[40] = {};
  const int count = swprintf_s(formatted, sizeof(formatted) / sizeof(formatted[0]),
                               L"%04u-%02u-%02u %02u:%02u:%02u UTC",
                               utc.wYear, utc.wMonth, utc.wDay, utc.wHour,
                               utc.wMinute, utc.wSecond);
  return count <= 0 ? "" : utf8(std::wstring(formatted, static_cast<std::size_t>(count)));
}

ProcessInfo process_info(DWORD pid,
                         const std::unordered_map<DWORD, DWORD>& parents,
                         const std::unordered_map<DWORD, std::string>& names) {
  ProcessInfo info;
  auto parent = parents.find(pid);
  if (parent != parents.end()) {
    info.parent_pid = parent->second;
  }
  auto name = names.find(pid);
  if (name != names.end()) {
    info.name = name->second;
  }
  if (info.name.empty()) {
    info.name = "unknown process";
  }
  auto parent_name = names.find(info.parent_pid);
  if (parent_name != names.end()) {
    info.parent_name = parent_name->second;
  }

  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (process == nullptr) {
    return info;
  }

  std::vector<wchar_t> path(32768);
  DWORD path_length = static_cast<DWORD>(path.size());
  if (QueryFullProcessImageNameW(process, 0, path.data(), &path_length)) {
    info.executable = utf8(std::wstring(path.data(), path_length));
    const auto separator = info.executable.find_last_of("\\/");
    if (name == names.end() && separator != std::string::npos) {
      info.name = info.executable.substr(separator + 1);
    }
  }

  FILETIME creation = {}, exit = {}, kernel = {}, user = {};
  if (GetProcessTimes(process, &creation, &exit, &kernel, &user)) {
    info.creation_filetime = (static_cast<std::uint64_t>(creation.dwHighDateTime) << 32) |
                             creation.dwLowDateTime;
    info.started_at = filetime_text(creation);
  }
  CloseHandle(process);
  return info;
}

std::string tcp_api_error(const char* table, DWORD error) {
  return std::string(table) + ": " + win32_message(error);
}

std::string join_errors(const std::vector<std::string>& errors) {
  std::string joined;
  for (const auto& error : errors) {
    if (!joined.empty()) {
      joined += "; ";
    }
    joined += error;
  }
  return joined;
}

std::wstring property_string(const EVENT_RECORD* event, const wchar_t* name) {
  PROPERTY_DATA_DESCRIPTOR descriptor = {};
  descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
  descriptor.ArrayIndex = ULONG_MAX;
  ULONG size = 0;
  if (TdhGetPropertySize(const_cast<EVENT_RECORD*>(event), 0, nullptr, 1,
                         &descriptor, &size) != ERROR_SUCCESS || size < sizeof(wchar_t)) {
    return L"";
  }
  std::vector<BYTE> bytes(size);
  if (TdhGetProperty(const_cast<EVENT_RECORD*>(event), 0, nullptr, 1,
                     &descriptor, size, bytes.data()) != ERROR_SUCCESS) {
    return L"";
  }
  auto* characters = reinterpret_cast<const wchar_t*>(bytes.data());
  std::size_t count = size / sizeof(wchar_t);
  while (count > 0 && characters[count - 1] == L'\0') {
    --count;
  }
  return std::wstring(characters, count);
}

bool property_u32(const EVENT_RECORD* event, const wchar_t* name, std::uint32_t& value) {
  PROPERTY_DATA_DESCRIPTOR descriptor = {};
  descriptor.PropertyName = reinterpret_cast<ULONGLONG>(name);
  descriptor.ArrayIndex = ULONG_MAX;
  ULONG size = 0;
  if (TdhGetPropertySize(const_cast<EVENT_RECORD*>(event), 0, nullptr, 1,
                         &descriptor, &size) != ERROR_SUCCESS ||
      (size != 1 && size != 2 && size != sizeof(value))) {
    return false;
  }
  value = 0;
  return TdhGetProperty(const_cast<EVENT_RECORD*>(event), 0, nullptr, 1,
                        &descriptor, size, reinterpret_cast<BYTE*>(&value)) ==
         ERROR_SUCCESS;
}

bool read_kernel_network_fields(const EVENT_RECORD* event, bool ipv6, ObservedEvent& output) {
  // The documented TCP/IP and UDP/IP MOF payloads share PID, size, daddr, saddr, dport, sport.
  const auto length = static_cast<std::size_t>(event->UserDataLength);
  const auto* data = static_cast<const std::uint8_t*>(event->UserData);
  const std::size_t address_length = ipv6 ? 16 : 4;
  const std::size_t minimum = sizeof(DWORD) * 2 + address_length * 2 + sizeof(USHORT) * 2;
  if (data == nullptr || length < minimum) {
    return false;
  }

  DWORD pid = 0;
  std::memcpy(&pid, data, sizeof(pid));
  std::size_t offset = sizeof(DWORD) * 2;
  const auto* destination = data + offset;
  offset += address_length;
  const auto* source = data + offset;
  offset += address_length;
  USHORT destination_port = 0;
  USHORT source_port = 0;
  std::memcpy(&destination_port, data + offset, sizeof(destination_port));
  offset += sizeof(destination_port);
  std::memcpy(&source_port, data + offset, sizeof(source_port));

  // The event header may describe a worker thread rather than the socket owner.
  output.pid = pid;
  output.family = ipv6 ? "IPv6" : "IPv4";
  output.remote_ip = ipv6 ? ipv6_text(destination) : ipv4_bytes_text(destination);
  const auto remote_port = ntohs(destination_port);
  const auto local_port = ntohs(source_port);
  const std::string local_ip = ipv6 ? ipv6_text(source) : ipv4_bytes_text(source);
  if (ipv6) {
    output.local = "[" + local_ip + "]:" + std::to_string(local_port);
    output.remote = "[" + output.remote_ip + "]:" + std::to_string(remote_port);
  } else {
    output.local = local_ip + ":" + std::to_string(local_port);
    output.remote = output.remote_ip + ":" + std::to_string(remote_port);
  }
  return true;
}

void queue_event(struct EventMonitor* monitor, ObservedEvent event);
void observe_dns_send(EventMonitor* monitor, const ObservedEvent& event);

std::vector<std::string> answer_ips(const std::wstring& results) {
  std::vector<std::string> output;
  std::size_t start = 0;
  while (start <= results.size()) {
    const auto end = results.find(L';', start);
    auto item = results.substr(start, end == std::wstring::npos ? end : end - start);
    while (!item.empty() && iswspace(item.front())) {
      item.erase(item.begin());
    }
    while (!item.empty() && iswspace(item.back())) {
      item.pop_back();
    }
    const auto candidate = utf8(item);
    ensure_winsock();
    if (!candidate.empty() && winsock_startup_error == 0) {
      IN_ADDR v4 = {};
      IN6_ADDR v6 = {};
      char formatted[INET6_ADDRSTRLEN] = {};
      if (InetPtonA(AF_INET, candidate.c_str(), &v4) == 1 &&
          InetNtopA(AF_INET, &v4, formatted, sizeof(formatted)) != nullptr) {
        output.emplace_back(formatted);
      } else if (InetPtonA(AF_INET6, candidate.c_str(), &v6) == 1 &&
                 IN6_IS_ADDR_V4MAPPED(&v6)) {
        std::memcpy(&v4, reinterpret_cast<const std::uint8_t*>(&v6) + 12, sizeof(v4));
        if (InetNtopA(AF_INET, &v4, formatted, sizeof(formatted)) != nullptr) {
          output.emplace_back(formatted);
        }
      } else if (InetPtonA(AF_INET6, candidate.c_str(), &v6) == 1 &&
                 InetNtopA(AF_INET6, &v6, formatted, sizeof(formatted)) != nullptr) {
        output.emplace_back(formatted);
      }
    }
    if (end == std::wstring::npos) {
      break;
    }
    start = end + 1;
  }
  return output;
}

void on_network_event(EVENT_RECORD* event, EventMonitor* monitor) {
  const bool is_tcp = IsEqualGUID(event->EventHeader.ProviderId, kTcpIpGuid);
  const bool is_udp = IsEqualGUID(event->EventHeader.ProviderId, kUdpIpGuid);
  if (!is_tcp && !is_udp) {
    return;
  }
  const UCHAR opcode = event->EventHeader.EventDescriptor.Opcode;
  const bool ipv6 = opcode >= 26;
  const bool send = opcode == 10 || opcode == 26;
  const bool connect = is_tcp && (opcode == 12 || opcode == 28);
  const bool reconnect = is_tcp && (opcode == 16 || opcode == 32);
  const bool accept = is_tcp && (opcode == 15 || opcode == 31);
  const bool disconnect = is_tcp && (opcode == 13 || opcode == 29);
  if (!send && !connect && !reconnect && !accept && !disconnect) {
    return;
  }

  ObservedEvent observed;
  observed.timestamp_filetime = static_cast<std::uint64_t>(event->EventHeader.TimeStamp.QuadPart);
  observed.protocol = is_tcp ? "TCP" : "UDP";
  observed.source = is_tcp ? "Windows kernel TcpIp ETW" : "Windows kernel UdpIp ETW";
  observed.direction = accept ? "ingress" : (send || connect || reconnect ? "egress" : "unknown");
  observed.kind = disconnect ? "TCP STATE"
                             : send ? "SENDTO" : accept ? "CONNECT" : "CONNECT ATTEMPT";
  observed.state = disconnect ? "CONNECTED -> DISCONNECTED"
                              : (accept ? "accepted"
                                 : reconnect ? "retry after failed connect"
                                 : connect ? "connect observed" : "send observed");
  if (!read_kernel_network_fields(event, ipv6, observed)) {
    return;
  }
  if (accept) {
    const auto peer = observed.local;
    observed.local = observed.remote;
    observed.remote = peer;
    observed.remote_ip = ipv6 ? peer.substr(1, peer.find(']') - 1)
                              : peer.substr(0, peer.rfind(':'));
  }
  if (is_udp && observed.remote.size() >= 3 &&
      observed.remote.compare(observed.remote.size() - 3, 3, ":53") == 0) {
    observe_dns_send(monitor, observed);
  }
  queue_event(monitor, std::move(observed));
}

void on_afd_event(EVENT_RECORD* event, EventMonitor* monitor) {
  const auto& descriptor = event->EventHeader.EventDescriptor;
  if (descriptor.Id != 1001 || descriptor.Version != 0) {
    return;
  }
  std::uint32_t enter_exit = 0;
  if (!property_u32(event, L"EnterExit", enter_exit) || enter_exit != 0) {
    return;
  }
  ObservedEvent observed;
  observed.timestamp_filetime = static_cast<std::uint64_t>(event->EventHeader.TimeStamp.QuadPart);
  observed.kind = "SOCKET CLOSE REQUEST";
  observed.source = "Microsoft-Windows-Winsock-AFD/1001";
  observed.direction = "unknown";
  observed.protocol = "unknown";
  observed.family = "unknown";
  observed.local = "unknown";
  observed.remote = "unknown";
  observed.state = "close requested";
  // AFD provides an opaque EPROCESS pointer, not a process ID or socket addresses.
  queue_event(monitor, std::move(observed));
}

void on_dns_event(EVENT_RECORD* event, EventMonitor* monitor) {
  if (!IsEqualGUID(event->EventHeader.ProviderId, kDnsClientGuid)) {
    return;
  }
  const auto event_id = event->EventHeader.EventDescriptor.Id;
  if (event_id != 3006 && event_id != 3008) {
    return;
  }

  const auto query_name = property_string(event, L"QueryName");
  if (query_name.empty()) {
    return;
  }

  ObservedEvent base;
  base.timestamp_filetime = static_cast<std::uint64_t>(event->EventHeader.TimeStamp.QuadPart);
  // The DNS provider may emit on behalf of a caller from the DNS service.
  base.pid = 0;
  base.protocol = "DNS";
  base.family = "unknown";
  base.local = "unknown";
  base.remote = "unknown";
  base.domain = utf8(query_name);
  base.source = event_id == 3006 ? "Microsoft-Windows-DNS-Client/3006"
                                 : "Microsoft-Windows-DNS-Client/3008";
  base.kind = event_id == 3006 ? "DNS QUERY" : "DNS RESPONSE";
  base.direction = event_id == 3006 ? "egress" : "ingress";
  base.state = event_id == 3006 ? "DNS query observed" : "DNS response observed";

  if (event_id == 3006) {
    queue_event(monitor, std::move(base));
    return;
  }

  const auto results = property_string(event, L"QueryResults");
  const auto addresses = answer_ips(results);
  if (addresses.empty()) {
    queue_event(monitor, std::move(base));
    return;
  }
  for (const auto& address : addresses) {
    auto answer = base;
    answer.resolved_ip = address;
    queue_event(monitor, std::move(answer));
  }
}

void WINAPI event_record_callback(EVENT_RECORD* event) {
  if (event == nullptr || event->UserContext == nullptr) {
    return;
  }
  auto* monitor = static_cast<EventMonitor*>(event->UserContext);
  if (IsEqualGUID(event->EventHeader.ProviderId, kDnsClientGuid)) {
    on_dns_event(event, monitor);
  } else if (IsEqualGUID(event->EventHeader.ProviderId, kWinsockAfdGuid)) {
    on_afd_event(event, monitor);
  } else {
    on_network_event(event, monitor);
  }
}

GUID session_guid() {
  const auto unique = GetTickCount64() ^ (static_cast<ULONGLONG>(GetCurrentProcessId()) << 32);
  GUID guid = {static_cast<DWORD>(unique), static_cast<WORD>(unique >> 32),
               static_cast<WORD>((unique >> 48) ^ 0xa5a5),
               {0x82, 0x4c, 0x19, 0x8a, 0x73, 0x21, 0x44, 0x60}};
  return guid;
}

std::vector<BYTE> trace_properties(const std::wstring& name) {
  const auto bytes = sizeof(EVENT_TRACE_PROPERTIES) + (name.size() + 1) * sizeof(wchar_t);
  std::vector<BYTE> storage(bytes, 0);
  auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(storage.data());
  properties->Wnode.BufferSize = static_cast<ULONG>(storage.size());
  properties->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
  properties->Wnode.ClientContext = 1;
  properties->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
  properties->BufferSize = 64;
  properties->MinimumBuffers = 16;
  properties->MaximumBuffers = 64;
  properties->FlushTimer = 1;
  properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
  std::memcpy(storage.data() + properties->LoggerNameOffset, name.c_str(),
              (name.size() + 1) * sizeof(wchar_t));
  return storage;
}

void stop_trace(TraceSession& session) {
  if (session.controller != 0) {
    auto storage = trace_properties(session.name);
    auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(storage.data());
    ControlTraceW(session.controller, session.name.c_str(), properties, EVENT_TRACE_CONTROL_STOP);
    session.controller = 0;
  }
  if (session.consumer != INVALID_PROCESSTRACE_HANDLE) {
    CloseTrace(session.consumer);
    session.consumer = INVALID_PROCESSTRACE_HANDLE;
  }
  if (session.consumer_thread.joinable()) {
    session.consumer_thread.join();
  }
}

DWORD start_trace(TraceSession& session, EventMonitor* monitor, bool kernel,
                  DWORD* afd_status = nullptr) {
  auto storage = trace_properties(session.name);
  auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(storage.data());
  properties->Wnode.Guid = session_guid();
  // Both sessions can start within the same system clock tick.
  properties->Wnode.Guid.Data4[7] = kernel ? 0x61 : 0x60;
  if (kernel) {
    properties->LogFileMode |= EVENT_TRACE_SYSTEM_LOGGER_MODE;
    properties->EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP;
  }
  const auto status = StartTraceW(&session.controller, session.name.c_str(), properties);
  if (status != ERROR_SUCCESS) {
    session.controller = 0;
    return status;
  }

  if (!kernel) {
    const auto enable_status = EnableTraceEx2(session.controller, &kDnsClientGuid,
                                               EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                               TRACE_LEVEL_VERBOSE, 0xffffffffffffffffULL,
                                               0, 0, nullptr);
    if (enable_status != ERROR_SUCCESS) {
      stop_trace(session);
      return enable_status;
    }
    // AFD is optional so DNS capture remains available if it cannot be enabled.
    if (afd_status != nullptr) {
      *afd_status = EnableTraceEx2(session.controller, &kWinsockAfdGuid,
                                   EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                   TRACE_LEVEL_INFORMATION, 0x4, 0, 0, nullptr);
    }
  }

  EVENT_TRACE_LOGFILEW logfile = {};
  logfile.LoggerName = const_cast<PWSTR>(session.name.c_str());
  logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
  logfile.EventRecordCallback = event_record_callback;
  logfile.Context = monitor;
  session.consumer = OpenTraceW(&logfile);
  if (session.consumer == INVALID_PROCESSTRACE_HANDLE) {
    const DWORD error = GetLastError();
    stop_trace(session);
    return error == ERROR_SUCCESS ? ERROR_INVALID_HANDLE : error;
  }
  try {
    session.consumer_thread = std::thread([handle = session.consumer]() mutable {
      ProcessTrace(&handle, 1, nullptr, nullptr);
    });
  } catch (...) {
    stop_trace(session);
    return ERROR_NOT_ENOUGH_MEMORY;
  }
  return ERROR_SUCCESS;
}

std::uint64_t filetime_now() {
  FILETIME now = {};
  GetSystemTimeAsFileTime(&now);
  return (static_cast<std::uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
}

std::string timestamp_text(std::uint64_t filetime, std::uint64_t& epoch_ms) {
  constexpr std::uint64_t kWindowsToUnixEpochMs = 11644473600000ULL;
  const auto wall_ms = filetime / 10000ULL;
  epoch_ms = wall_ms > kWindowsToUnixEpochMs ? wall_ms - kWindowsToUnixEpochMs : 0;
  const auto seconds = static_cast<std::time_t>(epoch_ms / 1000);
  std::tm local = {};
  if (localtime_s(&local, &seconds) != 0) {
    return "unknown time";
  }
  char output[48] = {};
  if (std::strftime(output, sizeof(output), "%Y-%m-%d %H:%M:%S", &local) == 0) {
    return "unknown time";
  }
  char result[56] = {};
  std::snprintf(result, sizeof(result), "%s.%03u", output,
                static_cast<unsigned>(epoch_ms % 1000));
  return result;
}

std::string state_key(const SocketRecord& socket) {
  return rust_string(socket.protocol) + "|" + rust_string(socket.family) + "|" +
         rust_string(socket.local) + "|" + rust_string(socket.remote) + "|" +
         std::to_string(socket.pid) + "|" + std::to_string(socket.process_start_ticks);
}

std::string endpoint_ip(const std::string& endpoint) {
  if (!endpoint.empty() && endpoint.front() == '[') {
    const auto close = endpoint.find(']');
    return close == std::string::npos ? "" : endpoint.substr(1, close - 1);
  }
  const auto separator = endpoint.rfind(':');
  return separator == std::string::npos ? "" : endpoint.substr(0, separator);
}

ObservedEvent sampled_state_event(const SocketRecord& socket, const std::string& old_state,
                                  const std::string& new_state, std::uint64_t now) {
  ObservedEvent event;
  event.timestamp_filetime = now;
  event.kind = "TCP STATE";
  event.source = "GetExtendedTcpTable state sample";
  event.direction = "unknown";
  event.protocol = "TCP";
  event.family = rust_string(socket.family);
  event.local = rust_string(socket.local);
  event.remote = rust_string(socket.remote);
  event.remote_ip = endpoint_ip(event.remote);
  event.state = old_state + " -> " + new_state;
  event.pid = socket.pid;
  return event;
}

struct EventMonitor {
  bool attempted = false;
  bool kernel_active = false;
  bool dns_active = false;
  bool state_sample_initialized = false;
  DWORD afd_status = ERROR_NOT_READY;
  std::string error;
  std::string dns_note;
  TraceSession kernel;
  TraceSession dns;
  std::unique_ptr<portdog_dns::Capture> packet_capture;
  bool packet_capture_active = false;
  std::mutex mutex;
  std::deque<ObservedEvent> pending;
  std::uint64_t dropped = 0;
  std::map<std::string, std::pair<std::string, SocketRecord>> tcp_states;
  std::chrono::steady_clock::time_point last_state_sample{};

  EventMonitor() {
    kernel.name = L"Portdog-Kernel-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                  std::to_wstring(GetTickCount64());
    dns.name = L"Portdog-User-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
               std::to_wstring(GetTickCount64());
  }

  ~EventMonitor() {
    stop_trace(dns);
    stop_trace(kernel);
    packet_capture.reset();
    ensure_winsock();
    if (winsock_startup_error == 0) {
      WSACleanup();
    }
  }
};

EventMonitor& event_monitor() {
  static EventMonitor monitor;
  return monitor;
}

void queue_event(EventMonitor* monitor, ObservedEvent event) {
  std::lock_guard<std::mutex> lock(monitor->mutex);
  if (monitor->pending.size() >= kEventQueueLimit) {
    ++monitor->dropped;
    return;
  }
  monitor->pending.push_back(std::move(event));
}

void observe_dns_send(EventMonitor* monitor, const ObservedEvent& event) {
  if (monitor->packet_capture) {
    monitor->packet_capture->send(event.timestamp_filetime, event.pid, event.local, event.remote);
  }
}

void deliver_dns_packet(EventMonitor* monitor, portdog_dns::Event packet) {
  auto make_event = [&] {
    ObservedEvent event;
    event.timestamp_filetime = packet.time;
    event.process_creation = packet.creation;
    event.pid = packet.pid;
    event.kind = packet.message.response ? "DNS RESPONSE" : "DNS QUERY";
    event.source = "Windows packet capture + kernel UdpIp ETW";
    event.direction = packet.message.response ? "ingress" : "egress";
    event.protocol = "DNS";
    event.family = packet.local.front() == '[' ? "IPv6" : "IPv4";
    event.local = packet.local;
    event.remote = packet.remote;
    event.domain = packet.message.name;
    event.state = packet.message.response ? "DNS response observed" : "DNS query observed";
    return event;
  };
  if (!packet.message.response) {
    queue_event(monitor, make_event());
    return;
  }
  for (const auto& answer : packet.message.answers) {
    auto event = make_event();
    event.resolved_ip = answer.address.size() == 4
        ? ipv4_bytes_text(answer.address.data())
        : ipv6_text(answer.address.data());
    event.dns_ttl = answer.ttl;
    queue_event(monitor, std::move(event));
  }
}

std::string process_start_failure(DWORD error) {
  if (error == ERROR_ACCESS_DENIED) {
    return "Windows event capture needs Administrator privileges to enable kernel TCP/IP ETW.";
  }
  if (error == ERROR_ALREADY_EXISTS) {
    return "Windows kernel TCP/IP ETW is already active in another system logger.";
  }
  return "Could not start Windows kernel TCP/IP event capture: " + win32_message(error);
}

void sample_tcp_state(EventMonitor& monitor) {
  const auto now = std::chrono::steady_clock::now();
  if (monitor.last_state_sample.time_since_epoch().count() != 0 &&
      now - monitor.last_state_sample < std::chrono::milliseconds(kSocketStateSampleMs)) {
    return;
  }
  monitor.last_state_sample = now;
  auto snapshot = collect_sockets();
  // An incomplete table cannot establish that a socket disappeared.
  if (!snapshot.error.empty()) {
    monitor.state_sample_initialized = false;
    monitor.tcp_states.clear();
    return;
  }
  const auto timestamp = filetime_now();
  std::map<std::string, std::pair<std::string, SocketRecord>> current;
  for (const auto& socket : snapshot.sockets) {
    if (rust_string(socket.protocol) != "TCP") {
      continue;
    }
    current.emplace(state_key(socket), std::make_pair(rust_string(socket.state), socket));
  }

  std::vector<ObservedEvent> changes;
  if (monitor.state_sample_initialized) {
    for (const auto& previous : monitor.tcp_states) {
      if (current.find(previous.first) == current.end()) {
        changes.push_back(sampled_state_event(previous.second.second, previous.second.first,
                                              "CLOSED", timestamp));
      }
    }
    for (const auto& entry : current) {
      const auto previous = monitor.tcp_states.find(entry.first);
      if (previous == monitor.tcp_states.end()) {
        changes.push_back(sampled_state_event(entry.second.second, "NEW", entry.second.first,
                                              timestamp));
      } else if (previous->second.first != entry.second.first) {
        changes.push_back(sampled_state_event(entry.second.second, previous->second.first,
                                              entry.second.first, timestamp));
      }
    }
  }
  monitor.tcp_states = std::move(current);
  monitor.state_sample_initialized = true;
  if (!changes.empty()) {
    std::lock_guard<std::mutex> lock(monitor.mutex);
    for (auto& change : changes) {
      if (monitor.pending.size() >= kEventQueueLimit) {
        ++monitor.dropped;
      } else {
        monitor.pending.push_back(std::move(change));
      }
    }
  }
}

ConnectionEvent connection_event(const ObservedEvent& observed,
                                 const ProcessInfo& process) {
  ConnectionEvent event;
  std::uint64_t epoch_ms = 0;
  event.timestamp = rust::String(timestamp_text(observed.timestamp_filetime, epoch_ms));
  event.timestamp_ms = epoch_ms;
  event.kind = rust::String(observed.kind);
  event.source = rust::String(observed.source);
  event.direction = rust::String(observed.direction);
  event.protocol = rust::String(observed.protocol);
  event.family = rust::String(observed.family);
  event.local = rust::String(observed.local);
  event.remote = rust::String(observed.remote);
  event.state = rust::String(observed.state);
  event.pid = observed.pid;
  event.process = rust::String(process.name.empty() ? "unknown process" : process.name);
  event.executable = rust::String(process.executable);
  event.uid = kUnknownUid;
  event.parent_pid = process.parent_pid;
  event.parent_process = rust::String(process.parent_name);
  event.started_at = rust::String(process.started_at);
  event.process_start_ticks = observed.process_creation != 0
                                  ? observed.process_creation : process.creation_filetime;
  event.fd = -1;
  event.remote_ip = rust::String(observed.remote_ip);
  event.domain = rust::String(observed.domain);
  event.resolved_ip = rust::String(observed.resolved_ip);
  event.dns_ttl = observed.dns_ttl;
  return event;
}

}  // namespace

Snapshot collect_sockets() {
  Snapshot snapshot;
  std::vector<RawSocket> sockets;
  std::vector<std::string> errors;
  DWORD tcp4_error = ERROR_SUCCESS;
  DWORD tcp6_error = ERROR_SUCCESS;
  DWORD udp4_error = ERROR_SUCCESS;
  DWORD udp6_error = ERROR_SUCCESS;
  const bool tcp4 = read_tcp4(sockets, tcp4_error);
  const bool tcp6 = read_tcp6(sockets, tcp6_error);
  const bool udp4 = read_udp4(sockets, udp4_error);
  const bool udp6 = read_udp6(sockets, udp6_error);
  if (!tcp4) errors.push_back(tcp_api_error("IPv4 TCP table", tcp4_error));
  if (!tcp6) errors.push_back(tcp_api_error("IPv6 TCP table", tcp6_error));
  if (!udp4) errors.push_back(tcp_api_error("IPv4 UDP table", udp4_error));
  if (!udp6) errors.push_back(tcp_api_error("IPv6 UDP table", udp6_error));
  if (errors.size() == 4) {
    snapshot.error = rust::String("Could not read Windows socket tables: " + join_errors(errors));
    return snapshot;
  }

  const auto parents = parent_process_ids();
  const auto names = process_names();
  std::unordered_map<DWORD, ProcessInfo> processes;
  for (const auto& socket : sockets) {
    SocketRecord row;
    row.protocol = rust::String(socket.protocol);
    row.family = rust::String(socket.family);
    row.local = rust::String(socket.local);
    row.remote = rust::String(socket.remote);
    row.state = rust::String(socket.state);
    row.pid = socket.pid;
    row.process = rust::String("unattributed");
    row.executable = rust::String("");
    row.uid = kUnknownUid;
    row.parent_pid = 0;
    row.parent_process = rust::String("");
    row.started_at = rust::String("");
    row.process_start_ticks = 0;
    row.owner_count = socket.pid == 0 ? 0 : 1;
    if (socket.pid != 0) {
      auto entry = processes.find(socket.pid);
      if (entry == processes.end()) {
        entry = processes.emplace(socket.pid, process_info(socket.pid, parents, names)).first;
      }
      const auto& process = entry->second;
      row.process = rust::String(process.name);
      row.executable = rust::String(process.executable);
      row.parent_pid = process.parent_pid;
      row.parent_process = rust::String(process.parent_name);
      row.started_at = rust::String(process.started_at);
      row.process_start_ticks = process.creation_filetime;
    }
    snapshot.sockets.push_back(std::move(row));
  }
  if (!errors.empty()) {
    snapshot.error = rust::String("Partial Windows socket collection: " + join_errors(errors));
  }
  return snapshot;
}

rust::String start_event_capture() {
  auto& monitor = event_monitor();
  if (monitor.attempted) {
    return rust::String(monitor.error);
  }
  monitor.attempted = true;

  ensure_winsock();
  if (winsock_startup_error != 0) {
    monitor.error = "Could not initialize Windows address formatting: " +
                    win32_message(static_cast<DWORD>(winsock_startup_error));
    return rust::String(monitor.error);
  }

  monitor.packet_capture = std::make_unique<portdog_dns::Capture>(
      [&monitor](portdog_dns::Event event) { deliver_dns_packet(&monitor, std::move(event)); });
  monitor.packet_capture_active = monitor.packet_capture->start();

  const DWORD kernel_status = start_trace(monitor.kernel, &monitor, true);
  monitor.kernel_active = kernel_status == ERROR_SUCCESS;
  if (!monitor.kernel_active) {
    monitor.error = process_start_failure(kernel_status);
    monitor.packet_capture.reset();
    monitor.packet_capture_active = false;
  }

  const DWORD dns_status = start_trace(monitor.dns, &monitor, false, &monitor.afd_status);
  monitor.dns_active = dns_status == ERROR_SUCCESS;
  if (!monitor.dns_active) {
    monitor.dns_note = "DNS query/answer ETW is unavailable: " + win32_message(dns_status);
  }
  return rust::String(monitor.error);
}

EventBatch poll_event_capture() {
  auto& monitor = event_monitor();
  if (monitor.packet_capture) monitor.packet_capture->report_test_progress();
  sample_tcp_state(monitor);

  std::deque<ObservedEvent> pending;
  std::uint64_t dropped = 0;
  {
    std::lock_guard<std::mutex> lock(monitor.mutex);
    pending.swap(monitor.pending);
    dropped = monitor.dropped;
  }

  EventBatch batch;
  batch.error = rust::String(monitor.error);
  batch.dropped = dropped;
  if (!monitor.kernel_active) {
    std::string coverage =
        "TCP state changes are sampled from the Windows socket tables; kernel connect/send ETW is unavailable. State changes between samples may be missed.";
    if (monitor.dns_active) {
      coverage += " DNS Client ETW records unattributed query/answer names and returned IPs; TTL is unknown.";
    } else {
      coverage += " DNS query/answer ETW is unavailable: " + monitor.dns_note;
    }
    coverage += " Kernel event capture needs Administrator privileges; Unix UID is unavailable on Windows.";
    batch.coverage = rust::String(coverage);
  } else {
    std::string coverage =
        "Windows kernel ETW records TCP connect/disconnect and TCP/UDP sends; TCP table sampling reports observed state changes and can miss changes between samples.";
    if (monitor.dns_active) {
      coverage += " DNS Client ETW records unattributed query/answer names and returned IPs; TTL is unknown.";
    } else {
      coverage += " DNS query/answer events are unavailable: " + monitor.dns_note;
    }
    coverage += " Capture requires Administrator privileges; Unix UID is unavailable on Windows.";
    batch.coverage = rust::String(coverage);
  }

  if (monitor.dns_active && monitor.afd_status == ERROR_SUCCESS) {
    batch.coverage = rust::String(rust_string(batch.coverage) +
        " Winsock AFD close requests have no reliable process or endpoint identity.");
  } else {
    batch.coverage = rust::String(rust_string(batch.coverage) +
        " Winsock close requests are unavailable.");
  }
  batch.coverage = rust::String(rust_string(batch.coverage) +
      " UDP socket tables expose no remote peer; send events show observed destinations.");
  const bool dns_available = monitor.packet_capture_active && monitor.packet_capture &&
                             monitor.packet_capture->available();
  if (dns_available) {
    batch.coverage = rust::String(rust_string(batch.coverage) +
        (monitor.packet_capture->using_pktmon() ? " Windows Packet Monitor streaming is active."
                                                : " Raw socket capture is active with limited inbound visibility."));
    batch.coverage = rust::String(rust_string(batch.coverage) +
        " Passive DNS correlates A/AAAA UDP with unique recent ETW sends on initially active non-loopback interfaces (up to 32 addresses). IPv6 link-local, fragmented IPv4, TCP and encrypted DNS are excluded; DNS service traffic identifies the service.");
  } else {
    batch.coverage = rust::String(rust_string(batch.coverage) +
        " Passive DNS process correlation is unavailable; capture requires Administrator access and a supported interface.");
  }
  const auto parents = parent_process_ids();
  const auto names = process_names();
  std::unordered_map<DWORD, ProcessInfo> process_cache;
  for (const auto& observed : pending) {
    ProcessInfo process;
    if (observed.pid != 0) {
      auto entry = process_cache.find(observed.pid);
      if (entry == process_cache.end()) {
        entry = process_cache.emplace(observed.pid,
                                      process_info(observed.pid, parents, names)).first;
      }
      process = entry->second;
      if ((process.creation_filetime != 0 &&
           observed.timestamp_filetime < process.creation_filetime) ||
          (observed.process_creation != 0 && process.creation_filetime != observed.process_creation)) {
        process = ProcessInfo{};
        process.name = "unknown process";
      }
    }
    batch.events.push_back(connection_event(observed, process));
  }
  return batch;
}

}  // namespace portdog
