#include "portdog/collector.hpp"

#include <arpa/inet.h>
#include <charconv>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <system_error>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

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
  std::string process;
  std::string executable;
  std::unordered_set<std::uint32_t> pids;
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

std::string tcp_state(const std::string& value) {
  unsigned int state = 0;
  if (!parse_number(value, state, 16)) {
    return "?";
  }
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
            owner.pid = pid;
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

  // shortcut: procfs snapshots can miss short-lived sockets; replace with event collection for Advanced history.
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
    row.owner_count = 0;

    const auto owner = owners.find(socket.inode);
    if (owner != owners.end()) {
      row.pid = owner->second.pid;
      row.process = rust::String(owner->second.process);
      row.executable = rust::String(owner->second.executable);
      row.owner_count = owner->second.count;
    }
    snapshot.sockets.push_back(std::move(row));
  }

  return snapshot;
}

}  // namespace portdog
