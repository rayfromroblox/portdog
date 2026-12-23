#pragma once

#include "dns_windows.hpp"
#include "pktmon_stream_windows.hpp"

#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <iphlpapi.h>
#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace portdog_dns {

inline std::uint64_t now() {
  FILETIME t{};
  GetSystemTimeAsFileTime(&t);
  return (static_cast<std::uint64_t>(t.dwHighDateTime) << 32) | t.dwLowDateTime;
}

inline std::string ip_text(int family, const void* address) {
  char text[INET6_ADDRSTRLEN]{};
  return InetNtopA(family, const_cast<void*>(address), text, sizeof(text)) ? text : "";
}

inline std::string endpoint(const std::string& ip, unsigned port, bool v6) {
  return v6 ? "[" + ip + "]:" + std::to_string(port) : ip + ":" + std::to_string(port);
}

struct Event {
  std::uint64_t time = 0;
  std::uint64_t creation = 0;
  DWORD pid = 0;
  std::string local;
  std::string remote;
  Message message;
};

class Capture {
  struct Socket {
    SOCKET handle;
    int family;
    std::string address;
    LPFN_WSARECVMSG receive;
    bool inbound_only;
  };
  struct Send {
    std::uint64_t time;
    std::uint64_t creation;
    DWORD pid;
    std::string local, remote;
  };
  struct Packet {
    std::uint64_t time;
    std::string local, remote;
    Message message;
  };
  struct Query {
    std::uint64_t time, creation;
    DWORD pid;
    bool ambiguous;
  };
  using Key = std::tuple<std::string, std::string, std::uint16_t, std::string, std::uint16_t>;
  static constexpr std::uint64_t second = 10000000ULL;
  static constexpr std::size_t limit = 4096;
  std::vector<Socket> sockets;
  std::map<std::string, bool> local_addresses;
  std::map<std::tuple<std::uint16_t, std::uint64_t, std::uint16_t>, std::uint64_t> appearances;
  std::vector<Send> sends;
  std::vector<Packet> packets;
  std::map<Key, Query> queries;
  std::uint64_t unsafe_until = 0;
  std::mutex mutex;
  std::atomic<bool> stopping{false};
  std::thread worker;
  std::function<void(Event)> deliver;
  portdog_pktmon::Stream pktmon;
  std::string test_server;
  std::atomic<unsigned> test_wire_query{0}, test_wire_response{0}, test_parse{0};
  std::atomic<unsigned> test_udp_inbound{0}, test_rcvall_inbound{0};
  std::atomic<unsigned> test_bad_length{0}, test_fragment{0};
  std::atomic<unsigned> test_response_size{0}, test_response_flags{0}, test_response_answers{0};
  std::atomic<unsigned> test_etw{0}, test_etw_identity{0}, test_etw_wildcard{0};
  std::atomic<unsigned> test_tuple{0}, test_matched{0}, test_paired{0};
  std::atomic<unsigned> test_local_match{0}, test_remote_match{0}, test_clock_fallback{0};
  std::atomic<unsigned> test_overflows{0}, test_rejected_sends{0}, test_queued_sends{0};
  std::atomic<unsigned> test_layout{0}, test_metadata_offset{0}, test_packet_offset{0}, test_data_size{0};
  std::atomic<bool> test_layout_reported{false};
  std::atomic<std::int64_t> test_stream_skew_ms{0}, test_send_skew_ms{0};
  std::atomic<unsigned> receive_errors{0};
  std::atomic<int> last_receive_error{0};
  unsigned open_errors = 0;
  int last_open_error = 0;
  std::chrono::steady_clock::time_point last_report{};

  static std::int64_t milliseconds_between(std::uint64_t a, std::uint64_t b) {
    return a >= b ? static_cast<std::int64_t>((a - b) / 10000)
                  : -static_cast<std::int64_t>((b - a) / 10000);
  }

  void overflow() {
    if (!test_server.empty()) ++test_overflows;
    unsafe_until = now() + 8 * second;
    sends.clear();
    packets.clear();
    queries.clear();
    appearances.clear();
  }

  static bool local_matches(const std::string& sent, const std::string& captured) {
    if (sent == captured) return true;
    if (captured.empty()) return false;
    const auto separator = sent.rfind(':');
    const auto captured_separator = captured.rfind(':');
    if (separator == std::string::npos || captured_separator == std::string::npos) return false;
    const auto address = sent.substr(0, separator);
    const bool wildcard = (address == "0.0.0.0" && captured.front() != '[') ||
                          (address == "[::]" && captured.front() == '[');
    return wildcard && sent.substr(separator) == captured.substr(captured_separator);
  }

  void receive_error() {
    const int error = WSAGetLastError();
    if (!test_server.empty() && error != WSAEWOULDBLOCK) {
      ++receive_errors;
      last_receive_error = error;
    }
  }

  void open_sockets(bool open_raw) {
    ULONG size = 0;
    constexpr ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                            GAA_FLAG_SKIP_DNS_SERVER;
    if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, nullptr, &size) != ERROR_BUFFER_OVERFLOW)
      return;
    std::vector<BYTE> storage(size);
    auto* adapters = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(storage.data());
    if (GetAdaptersAddresses(AF_UNSPEC, flags, nullptr, adapters, &size) != NO_ERROR) return;
    std::map<std::string, bool> seen;
    for (auto* a = adapters; a && seen.size() < 32; a = a->Next) {
      if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
      for (auto* u = a->FirstUnicastAddress; u && seen.size() < 32; u = u->Next) {
        auto* sa = u->Address.lpSockaddr;
        if (!sa || (sa->sa_family != AF_INET && sa->sa_family != AF_INET6)) continue;
        const bool v6 = sa->sa_family == AF_INET6;
        if (v6 && IN6_IS_ADDR_LINKLOCAL(&reinterpret_cast<sockaddr_in6*>(sa)->sin6_addr))
          continue;
        auto* addr = v6 ? static_cast<void*>(&reinterpret_cast<sockaddr_in6*>(sa)->sin6_addr)
                        : static_cast<void*>(&reinterpret_cast<sockaddr_in*>(sa)->sin_addr);
        auto address = ip_text(sa->sa_family, addr);
        if (address.empty() || !seen.emplace(address, true).second) continue;
        if (!open_raw) continue;
        SOCKET s = socket(sa->sa_family, SOCK_RAW, v6 ? IPPROTO_IPV6 : IPPROTO_IP);
        if (s == INVALID_SOCKET) {
          ++open_errors;
          last_open_error = WSAGetLastError();
          continue;
        }
        DWORD returned = 0;
        LPFN_WSARECVMSG receive = nullptr;
        if (v6) {
          GUID id = WSAID_WSARECVMSG;
          DWORD enabled = 1;
          if (setsockopt(s, IPPROTO_IPV6, IPV6_PKTINFO, reinterpret_cast<const char*>(&enabled),
                         sizeof(enabled)) == SOCKET_ERROR ||
              WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id), &receive,
                       sizeof(receive), &returned, nullptr, nullptr) == SOCKET_ERROR) {
            ++open_errors;
            last_open_error = WSAGetLastError();
            closesocket(s);
            continue;
          }
        }
        u_long nonblocking = 1;
        RCVALL_VALUE mode = RCVALL_IPLEVEL;
        if (bind(s, sa, u->Address.iSockaddrLength) == SOCKET_ERROR ||
            ioctlsocket(s, FIONBIO, &nonblocking) == SOCKET_ERROR ||
            WSAIoctl(s, SIO_RCVALL, &mode, sizeof(mode), nullptr, 0, &returned,
                     nullptr, nullptr) == SOCKET_ERROR) {
          ++open_errors;
          last_open_error = WSAGetLastError();
          closesocket(s);
          continue;
        }
        sockets.push_back({s, sa->sa_family, address, receive, false});
        if (!v6) {
          // A protocol-specific raw socket receives inbound UDP independently of RCVALL.
          SOCKET inbound = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);
          if (inbound == INVALID_SOCKET) {
            ++open_errors;
            last_open_error = WSAGetLastError();
          } else if (bind(inbound, sa, u->Address.iSockaddrLength) == SOCKET_ERROR ||
                     ioctlsocket(inbound, FIONBIO, &nonblocking) == SOCKET_ERROR) {
            ++open_errors;
            last_open_error = WSAGetLastError();
            closesocket(inbound);
          } else {
            sockets.push_back({inbound, AF_INET, std::move(address), nullptr, true});
          }
        }
      }
    }
    local_addresses = std::move(seen);
  }

  bool receive_packet(const Socket& s) {
    BYTE data[65536];
    sockaddr_storage from{};
    int from_size = sizeof(from);
    int length = SOCKET_ERROR;
    std::string source, destination;
    const BYTE* udp = data;
    std::size_t udp_size = 0;
    if (s.family == AF_INET) {
      length = recvfrom(s.handle, reinterpret_cast<char*>(data), sizeof(data), 0,
                        reinterpret_cast<sockaddr*>(&from), &from_size);
      if (length == SOCKET_ERROR) {
        receive_error();
        return false;
      }
      if (length < 20 || (data[0] >> 4) != 4 || data[9] != IPPROTO_UDP) return true;
      const auto header = static_cast<std::size_t>((data[0] & 15) * 4);
      const auto total = static_cast<std::size_t>(word(data + 2));
      if (header < 20 || header + 8 > static_cast<std::size_t>(length)) return true;
      const bool test_inbound = !test_server.empty() && ip_text(AF_INET, data + 12) == test_server &&
                                word(data + header) == 53;
      if (test_inbound) {
        if (s.inbound_only) ++test_udp_inbound;
        else ++test_rcvall_inbound;
      }
      if (total > static_cast<std::size_t>(length) || total < header + 8) {
        if (test_inbound) ++test_bad_length;
        return true;
      }
      if ((word(data + 6) & 0x3fff) != 0) {
        if (test_inbound) ++test_fragment;
        return true;
      }
      source = ip_text(AF_INET, data + 12);
      destination = ip_text(AF_INET, data + 16);
      udp = data + header;
      udp_size = total - header;
    } else {
      // Windows raw IPv6 sockets omit IPv6 headers. Packet info supplies the destination.
      union { WSACMSGHDR align; BYTE bytes[WSA_CMSG_SPACE(sizeof(IN6_PKTINFO))]; } control{};
      WSABUF buffer{sizeof(data), reinterpret_cast<char*>(data)};
      WSAMSG msg{};
      msg.name = reinterpret_cast<sockaddr*>(&from);
      msg.namelen = sizeof(from);
      msg.lpBuffers = &buffer;
      msg.dwBufferCount = 1;
      msg.Control.buf = reinterpret_cast<char*>(control.bytes);
      msg.Control.len = sizeof(control.bytes);
      DWORD returned_unused = 0;
      if (s.receive(s.handle, &msg, &returned_unused, nullptr, nullptr) == SOCKET_ERROR) {
        receive_error();
        return false;
      }
      length = static_cast<int>(returned_unused);
      if (from.ss_family != AF_INET6 || (msg.dwFlags & (MSG_TRUNC | MSG_CTRUNC))) return true;
      source = ip_text(AF_INET6, &reinterpret_cast<sockaddr_in6*>(&from)->sin6_addr);
      for (auto* c = WSA_CMSG_FIRSTHDR(&msg); c; c = WSA_CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO &&
            c->cmsg_len >= WSA_CMSG_LEN(sizeof(IN6_PKTINFO))) {
          IN6_PKTINFO info{};
          std::memcpy(&info, WSA_CMSG_DATA(c), sizeof(info));
          destination = ip_text(AF_INET6, &info.ipi6_addr);
          break;
        }
      }
      if (length < 8) return true;
      udp_size = static_cast<std::size_t>(length);
    }
    accept_udp(now(), source, destination, udp, udp_size, s.family == AF_INET6,
               s.address, s.inbound_only);
    return true;
  }

  void accept_udp(std::uint64_t timestamp, const std::string& source,
                  const std::string& destination, const BYTE* udp, std::size_t udp_size,
                  bool v6, const std::string& local_address, bool inbound_only) {
    if (source.empty() || destination.empty() || udp_size < 8) return;
    const auto sport = word(udp), dport = word(udp + 2), bytes = word(udp + 4);
    if (!test_server.empty() && source == test_server && sport == 53) {
      if (bytes >= 20 && bytes <= udp_size && word(udp + 8) == 0x1234) {
        test_response_size = bytes - 8;
        test_response_flags = word(udp + 10);
        test_response_answers = word(udp + 14);
      }
    }
    if (bytes < 20 || bytes > udp_size) return;
    const bool test_packet = !test_server.empty() && word(udp + 8) == 0x1234 &&
        ((destination == test_server && dport == 53) || (source == test_server && sport == 53));
    if (test_packet) {
      if (source == test_server) ++test_wire_response;
      else ++test_wire_query;
    }
    const bool outgoing = source == local_address && dport == 53 && sport != 53;
    const bool incoming = destination == local_address && sport == 53 && dport != 53;
    if (inbound_only && !incoming) return;
    if (!outgoing && !incoming) return;
    Message message;
    if (!parse(udp + 8, bytes - 8, message) || message.response != incoming) return;
    if (test_packet && message.name == "example.com") ++test_parse;
    Packet packet{timestamp, outgoing ? endpoint(source, sport, v6) : endpoint(destination, dport, v6),
                  outgoing ? endpoint(destination, dport, v6) : endpoint(source, sport, v6),
                  std::move(message)};
    std::lock_guard<std::mutex> lock(mutex);
    if (packet.time < unsafe_until) return;
    if (packets.size() >= limit) overflow();
    else packets.push_back(std::move(packet));
  }

  void receive_stream_packet(portdog_pktmon::Packet packet) {
    if (packet.lost) {
      std::lock_guard<std::mutex> lock(mutex);
      overflow();
      return;
    }
    if (packet.bytes.empty()) return;
    const BYTE* data = packet.bytes.data();
    std::size_t size = packet.bytes.size();
    if (packet.type == 1) {
      if (size < 14) return;
      auto ether_type = word(data + 12);
      data += 14;
      size -= 14;
      for (unsigned tags = 0; tags < 2 && (ether_type == 0x8100 || ether_type == 0x88a8); ++tags) {
        if (size < 4) return;
        ether_type = word(data + 2);
        data += 4;
        size -= 4;
      }
      if (ether_type != 0x0800 && ether_type != 0x86dd) return;
    } else if (packet.type != 3) {
      return;
    }
    const bool v6 = size >= 1 && (data[0] >> 4) == 6;
    const BYTE* udp = nullptr;
    std::size_t udp_size = 0;
    std::string source, destination;
    if (v6) {
      // Extension headers and fragments are deliberately excluded.
      if (size < 48 || data[6] != IPPROTO_UDP) return;
      const auto payload = static_cast<std::size_t>(word(data + 4));
      if (payload < 8 || payload + 40 > size) return;
      source = ip_text(AF_INET6, data + 8);
      destination = ip_text(AF_INET6, data + 24);
      udp = data + 40;
      udp_size = payload;
    } else {
      if (size < 28 || (data[0] >> 4) != 4 || data[9] != IPPROTO_UDP) return;
      const auto header = static_cast<std::size_t>((data[0] & 15) * 4);
      const auto total = static_cast<std::size_t>(word(data + 2));
      if (header < 20 || total < header + 8 || total > size || (word(data + 6) & 0x3fff))
        return;
      source = ip_text(AF_INET, data + 12);
      destination = ip_text(AF_INET, data + 16);
      udp = data + header;
      udp_size = total - header;
    }
    if (source.empty() || destination.empty() || udp_size < 8) return;
    const auto sport = word(udp), dport = word(udp + 2);
    const bool outgoing = dport == 53 && sport != 53 && local_addresses.count(source);
    const bool incoming = sport == 53 && dport != 53 && local_addresses.count(destination);
    if (!outgoing && !incoming) return;
    const auto received = now();
    const auto skew = milliseconds_between(received, packet.timestamp);
    Message probe;
    if (!test_server.empty() && outgoing && destination == test_server &&
        udp_size >= 20 && word(udp + 8) == 0x1234 &&
        word(udp + 4) >= 20 && word(udp + 4) <= udp_size &&
        parse(udp + 8, word(udp + 4) - 8, probe) && probe.name == "example.com") {
      test_stream_skew_ms = skew;
      test_layout = packet.timestamp_layout;
      test_metadata_offset = packet.metadata_offset;
      test_packet_offset = packet.packet_offset;
      test_data_size = packet.data_size;
      if (!test_layout_reported.exchange(true)) {
        std::fprintf(stderr, "Windows DNS smoke Pktmon layout: timestamp_offset=%u "
                     "metadata_offset=%u packet_offset=%u data_size=%u\n",
                     packet.timestamp_layout, packet.metadata_offset, packet.packet_offset,
                     packet.data_size);
      }
    }
    // Reject delayed packets with plausible wall-clock timestamps. Only use
    // receive time when the timestamp cannot represent a modern FILETIME.
    constexpr std::uint64_t year_2000_filetime = 125911584000000000ULL;
    if (packet.timestamp < year_2000_filetime) {
      packet.timestamp = received;
      if (!test_server.empty()) ++test_clock_fallback;
    } else if (skew < -1000 || skew > 1000) {
      return;
    }
    {
      std::lock_guard<std::mutex> lock(mutex);
      const auto key = std::make_tuple(packet.processor, packet.group, packet.packet_count);
      if (appearances.count(key)) return;
      if (appearances.size() >= limit) {
        overflow();
        return;
      }
      appearances.emplace(key, now());
    }
    // Restrict processing to DNS and local endpoints before parsing any payload.
    if (outgoing) {
      accept_udp(packet.timestamp, source, destination, udp, udp_size, v6, source, false);
    } else {
      accept_udp(packet.timestamp, source, destination, udp, udp_size, v6, destination, true);
    }
  }

  void reconcile() {
    std::vector<Event> events;
    const auto current = now();
    {
      std::lock_guard<std::mutex> lock(mutex);
      std::stable_sort(packets.begin(), packets.end(), [](const Packet& a, const Packet& b) {
        return a.time == b.time ? a.message.response < b.message.response : a.time < b.time;
      });
      if (!test_server.empty()) {
        for (const auto& packet : packets) {
          if (packet.message.response || packet.message.id != 0x1234 ||
              packet.message.name != "example.com") continue;
          for (const auto& send : sends) {
            if (send.pid != GetCurrentProcessId() || send.remote != test_server + ":53") continue;
            if (local_matches(send.local, packet.local)) test_local_match = 1;
            if (send.remote == packet.remote) test_remote_match = 1;
            test_send_skew_ms = milliseconds_between(packet.time, send.time);
          }
        }
      }
      auto packet = packets.begin();
      while (packet != packets.end()) {
        if (current < packet->time || current - packet->time < 2 * second) {
          ++packet;
          continue;
        }
        auto& p = *packet;
        Key key{p.local, p.remote, p.message.id, p.message.name, p.message.type};
        if (!p.message.response) {
          DWORD pid = 0;
          std::uint64_t creation = 0;
          bool ambiguous = false;
          for (const auto& send : sends) {
            if (!local_matches(send.local, p.local) || send.remote != p.remote ||
                send.time > p.time + second / 10 || p.time > send.time + second) continue;
            if (!test_server.empty() && p.message.id == 0x1234 && p.message.name == "example.com")
              ++test_tuple;
            if (!send.pid || !send.creation || (pid && (pid != send.pid || creation != send.creation))) {
              ambiguous = true;
              break;
            }
            pid = send.pid;
            creation = send.creation;
          }
          auto existing = queries.find(key);
          if (existing != queries.end() && (existing->second.pid != pid ||
              existing->second.creation != creation || existing->second.ambiguous)) ambiguous = true;
          if (queries.size() < limit || existing != queries.end()) {
            queries[key] = {p.time, creation, pid, ambiguous || pid == 0};
          }
          if (pid && creation && !ambiguous) {
            if (!test_server.empty() && p.message.id == 0x1234 && p.message.name == "example.com")
              ++test_matched;
            events.push_back({p.time, creation, pid, p.local, p.remote, p.message});
          }
        } else {
          auto query = queries.find(key);
          if (query != queries.end()) {
            const auto q = query->second;
            const bool in_window = p.time + second / 10 >= q.time && p.time <= q.time + 5 * second;
            if (!q.ambiguous && in_window) {
              if (!test_server.empty() && p.message.id == 0x1234 && p.message.name == "example.com")
                ++test_paired;
              events.push_back({p.time, q.creation, q.pid, p.local, p.remote, p.message});
            }
            if (in_window || p.time > q.time + 5 * second) queries.erase(query);
          } else if (current - p.time < 5 * second) {
            ++packet;
            continue;
          }
        }
        packet = packets.erase(packet);
      }
      sends.erase(std::remove_if(sends.begin(), sends.end(), [current](const Send& s) {
        return current < s.time || current - s.time > 5 * second;
      }), sends.end());
      for (auto it = queries.begin(); it != queries.end();) {
        if (current < it->second.time || current - it->second.time > 8 * second) it = queries.erase(it);
        else ++it;
      }
      for (auto it = appearances.begin(); it != appearances.end();) {
        if (current < it->second || current - it->second > 5 * second) it = appearances.erase(it);
        else ++it;
      }
    }
    for (auto& event : events) deliver(std::move(event));
  }

 public:
  explicit Capture(std::function<void(Event)> callback) : deliver(std::move(callback)) {}
  ~Capture() {
    stopping = true;
    pktmon.stop();
    if (worker.joinable()) worker.join();
    for (const auto& s : sockets) closesocket(s.handle);
  }
  bool start() {
    // The CI smoke test uses a fixed transaction ID and name. Never log packet contents.
    if (const char* server = std::getenv("PORTDOG_TEST_DNS_SERVER")) test_server = server;
    open_sockets(false);
    if (!local_addresses.empty()) {
      pktmon.start([this](portdog_pktmon::Packet packet) {
        receive_stream_packet(std::move(packet));
      });
    }
    if (!pktmon.running()) {
      pktmon.stop();
      open_sockets(true);
    }
    if (sockets.empty() && !pktmon.running()) return false;
    try {
      worker = std::thread([this] {
        while (!stopping) {
          if (!pktmon.running()) {
            for (const auto& s : sockets) {
              // Each socket is nonblocking, and the loop bounds work per interface.
              for (unsigned i = 0; i < 64 && receive_packet(s); ++i) {}
            }
          }
          reconcile();
          std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
      });
    } catch (...) {
      pktmon.stop();
      return false;
    }
    return true;
  }
  bool available() const { return pktmon.running() || !sockets.empty(); }
  bool using_pktmon() const { return pktmon.running(); }
  void send(std::uint64_t time, DWORD pid, const std::string& local, const std::string& remote) {
    if (!worker.joinable()) return;
    std::uint64_t creation = 0;
    HANDLE process = pid ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) : nullptr;
    if (process) {
      FILETIME start{}, exit{}, kernel{}, user{};
      if (GetProcessTimes(process, &start, &exit, &kernel, &user)) {
        creation = (static_cast<std::uint64_t>(start.dwHighDateTime) << 32) | start.dwLowDateTime;
        if (creation > time) creation = 0;
      }
      CloseHandle(process);
    }
    if (!test_server.empty() && pid == GetCurrentProcessId() && remote == test_server + ":53") {
      ++test_etw;
      if (creation) ++test_etw_identity;
      if (local.rfind("0.0.0.0:", 0) == 0) ++test_etw_wildcard;
    }
    std::lock_guard<std::mutex> lock(mutex);
    if (time < unsafe_until) {
      if (!test_server.empty()) ++test_rejected_sends;
      return;
    }
    if (sends.size() >= limit) overflow();
    else {
      sends.push_back({time, creation, pid, local, remote});
      if (!test_server.empty()) ++test_queued_sends;
    }
  }
  void report_test_progress() {
    if (test_server.empty()) return;
    const auto current = std::chrono::steady_clock::now();
    if (last_report.time_since_epoch().count() != 0 &&
        current - last_report < std::chrono::seconds(5)) return;
    last_report = current;
    std::fprintf(stderr,
        "Windows DNS smoke counters: sockets=%zu open_errors=%u last_wsa_error=%d "
        "receive_errors=%u last_receive_error=%d pktmon=%u pktmon_error=%08lx "
        "wire_query=%u wire_response=%u parsed=%u own_etw_send=%u "
        "identified=%u wildcard=%u tuple=%u matched=%u paired=%u "
        "rcvall_inbound=%u udp_inbound=%u bad_length=%u fragment=%u "
        "response_size=%u response_flags=%u response_answers=%u "
        "local_match=%u remote_match=%u clock_fallback=%u stream_skew_ms=%lld send_skew_ms=%lld "
        "layout=%u metadata_offset=%u packet_offset=%u data_size=%u "
        "overflows=%u rejected_sends=%u queued_sends=%u\n",
        sockets.size(), open_errors, last_open_error, receive_errors.load(),
        last_receive_error.load(), pktmon.running() ? 1u : 0u,
        static_cast<unsigned long>(pktmon.error()), test_wire_query.load(),
        test_wire_response.load(), test_parse.load(), test_etw.load(), test_etw_identity.load(),
        test_etw_wildcard.load(), test_tuple.load(), test_matched.load(), test_paired.load(),
        test_rcvall_inbound.load(), test_udp_inbound.load(), test_bad_length.load(),
        test_fragment.load(), test_response_size.load(),
        test_response_flags.load(), test_response_answers.load(), test_local_match.load(),
        test_remote_match.load(), test_clock_fallback.load(),
        static_cast<long long>(test_stream_skew_ms.load()),
        static_cast<long long>(test_send_skew_ms.load()), test_layout.load(),
        test_metadata_offset.load(), test_packet_offset.load(), test_data_size.load(),
        test_overflows.load(), test_rejected_sends.load(), test_queued_sends.load());
  }
};

}  // namespace portdog_dns
