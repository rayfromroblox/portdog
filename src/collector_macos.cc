#include "portdog/collector.hpp"

#include <arpa/inet.h>
#include <libproc.h>
#include <netinet/in.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <spawn.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <mutex>
#include <set>
#include <cctype>
#include <cstdint>
#include <csignal>
#include <utility>
#include <sstream>
#include <string>
#include <vector>

extern char **environ;

namespace portdog {
namespace {

std::string utc_time(std::uint64_t ms) {
  const auto seconds = static_cast<time_t>(ms / 1000);
  struct tm utc {};
  char buffer[32];
  if (!gmtime_r(&seconds, &utc) || !strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%S", &utc)) return {};
  char fraction[8];
  snprintf(fraction, sizeof(fraction), ".%03uZ", static_cast<unsigned>(ms % 1000));
  return std::string(buffer) + fraction;
}

std::uint64_t now_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
}

const char *tcp_state(int state) {
  switch (state) {
    case TSI_S_CLOSED: return "CLOSED";
    case TSI_S_LISTEN: return "LISTEN";
    case TSI_S_SYN_SENT: return "SYN_SENT";
    case TSI_S_SYN_RECEIVED: return "SYN_RECV";
    case TSI_S_ESTABLISHED: return "ESTABLISHED";
    case TSI_S__CLOSE_WAIT: return "CLOSE_WAIT";
    case TSI_S_FIN_WAIT_1: return "FIN_WAIT1";
    case TSI_S_FIN_WAIT_2: return "FIN_WAIT2";
    case TSI_S_CLOSING: return "CLOSING";
    case TSI_S_LAST_ACK: return "LAST_ACK";
    case TSI_S_TIME_WAIT: return "TIME_WAIT";
    default: return "UNKNOWN";
  }
}

std::string endpoint(const void *address, int family, int port) {
  char buffer[INET6_ADDRSTRLEN];
  if (!inet_ntop(family, address, buffer, sizeof(buffer))) return {};
  std::string host(buffer);
  if (family == AF_INET6) host = "[" + host + "]";
  return host + ":" + std::to_string(ntohs(static_cast<uint16_t>(port)));
}

struct Owner {
  uint32_t pid = 0, uid = UINT32_MAX, ppid = 0;
  uint64_t start = 0;
  std::string name, path, parent, started;
};

Owner owner_for(pid_t pid) {
  Owner owner;
  struct proc_bsdinfo info {};
  if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info)) return owner;
  owner.pid = info.pbi_pid;
  owner.uid = info.pbi_uid;
  owner.ppid = info.pbi_ppid;
  owner.start = info.pbi_start_tvsec * 1000000ULL + info.pbi_start_tvusec;
  owner.started = utc_time(owner.start / 1000);
  char name[PROC_PIDPATHINFO_MAXSIZE] {};
  if (proc_name(pid, name, sizeof(name)) > 0) owner.name = name;
  else owner.name = info.pbi_comm;
  char path[PROC_PIDPATHINFO_MAXSIZE] {};
  if (proc_pidpath(pid, path, sizeof(path)) > 0) owner.path = path;
  char parent[PROC_PIDPATHINFO_MAXSIZE] {};
  if (owner.ppid && proc_name(owner.ppid, parent, sizeof(parent)) > 0) owner.parent = parent;
  return owner;
}

template <typename T> void set_owner(T &row, const Owner &owner) {
  row.pid = owner.pid;
  row.uid = owner.uid;
  row.parent_pid = owner.ppid;
  row.process_start_ticks = owner.start;
  row.process = rust::String(owner.name);
  row.executable = rust::String(owner.path);
  row.parent_process = rust::String(owner.parent);
  row.started_at = rust::String(owner.started);
}

struct Row {
  Owner owner;
  int fd = -1;
  uint64_t socket = 0;
  std::string protocol, family, local, remote, state;
};

bool socket_row(pid_t pid, int fd, const Owner &owner, Row &row) {
  struct socket_fdinfo info {};
  if (proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info)) != sizeof(info)) return false;
  const auto &socket = info.psi;
  if (socket.soi_family != AF_INET && socket.soi_family != AF_INET6) return false;
  if (socket.soi_protocol != IPPROTO_TCP && socket.soi_protocol != IPPROTO_UDP) return false;
  const bool tcp = socket.soi_protocol == IPPROTO_TCP;
  if (tcp && socket.soi_kind != SOCKINFO_TCP) return false;
  if (!tcp && socket.soi_kind != SOCKINFO_IN) return false;
  const auto &ip = tcp ? socket.soi_proto.pri_tcp.tcpsi_ini : socket.soi_proto.pri_in;
  const int family = socket.soi_family;
  const void *local = family == AF_INET ? static_cast<const void *>(&ip.insi_laddr.ina_46.i46a_addr4) : &ip.insi_laddr.ina_6;
  const void *remote = family == AF_INET ? static_cast<const void *>(&ip.insi_faddr.ina_46.i46a_addr4) : &ip.insi_faddr.ina_6;
  row.owner = owner;
  row.fd = fd;
  row.socket = socket.soi_so;
  row.protocol = tcp ? "TCP" : "UDP";
  row.family = family == AF_INET ? "IPv4" : "IPv6";
  row.local = endpoint(local, family, ip.insi_lport);
  row.remote = endpoint(remote, family, ip.insi_fport);
  row.state = tcp ? tcp_state(socket.soi_proto.pri_tcp.tcpsi_state) : "N/A";
  return true;
}

std::vector<Row> sockets() {
  std::vector<Row> rows;
  int size = proc_listallpids(nullptr, 0);
  if (size <= 0) return rows;
  std::vector<pid_t> pids(size + 256);
  int count = proc_listallpids(pids.data(), static_cast<int>(pids.size() * sizeof(pid_t)));
  for (int i = 0; i < std::min(count, static_cast<int>(pids.size())); ++i) {
    pid_t pid = pids[i];
    if (pid <= 0) continue;
    Owner owner = owner_for(pid);
    if (!owner.pid) continue;
    int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, nullptr, 0);
    if (bytes <= 0) continue;
    std::vector<struct proc_fdinfo> fds(bytes / sizeof(struct proc_fdinfo) + 32);
    bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds.data(), static_cast<int>(fds.size() * sizeof(fds[0])));
    for (int j = 0; j < bytes / static_cast<int>(sizeof(fds[0])); ++j) {
      if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
      Row row;
      if (socket_row(pid, fds[j].proc_fd, owner, row)) rows.push_back(std::move(row));
    }
  }
  return rows;
}

using Key = std::pair<uint32_t, int>;
struct Capture {
  std::mutex mutex;
  pid_t child = -1, tcp_child = -1;
  int output = -1, errors = -1, tcp_output = -1, tcp_errors = -1;
  bool started = false, ready = false, tcp_ready = false, tcp_failed = false;
  uint64_t scan_ms = 0;
  std::string tcp_pending, tcp_error_log;
  std::string pending, error_pending, error;
  std::map<Key, Row> previous;
  std::map<std::pair<std::string, std::string>, Key> tcp_index;
  std::chrono::steady_clock::time_point last_scan;
  ~Capture() {
    for (pid_t pid : {child, tcp_child}) {
      if (pid > 0) { kill(pid, SIGTERM); while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {} }
    }
    for (int fd : {output, errors, tcp_output, tcp_errors}) if (fd >= 0) close(fd);
  }
};
Capture &capture() { static Capture value; return value; }

ConnectionEvent event_for(const Row &row, const char *kind, const char *source, const char *direction,
                          const std::string &state, uint64_t ms) {
  ConnectionEvent event {};
  event.timestamp_ms = ms;
  event.timestamp = rust::String(utc_time(ms));
  event.kind = rust::String(kind);
  event.source = rust::String(source);
  event.direction = rust::String(direction);
  event.protocol = rust::String(row.protocol);
  event.family = rust::String(row.family);
  event.local = rust::String(row.local);
  event.remote = rust::String(row.remote);
  const auto colon = row.remote.rfind(':');
  if (colon != std::string::npos) {
    auto ip = row.remote.substr(0, colon);
    if (ip.size() >= 2 && ip.front() == '[' && ip.back() == ']') ip = ip.substr(1, ip.size() - 2);
    event.remote_ip = rust::String(ip);
  }
  event.state = rust::String(state);
  event.fd = row.fd;
  set_owner(event, row.owner);
  return event;
}

std::string read_available(int fd) {
  std::string result;
  char buffer[8192];
  ssize_t n;
  while (result.size() < 1024 * 1024 && (n = read(fd, buffer, sizeof(buffer))) > 0)
    result.append(buffer, n);
  return result;
}

// DTrace reports syscall entry. Darwin's protected processes remain invisible under SIP.
std::string trace_program() {
  std::ostringstream program;
  program << "BEGIN { printf(\"READY\\n\"); }\n";
  // Copy only the sockaddr size supplied by the caller. The first two bytes
  // are Darwin's length and address family.
  for (const auto &call : {std::string("connect"), std::string("sendto")}) {
    const char *address = call == "connect" ? "arg1" : "arg4";
    const char *length = call == "connect" ? "arg2" : "arg5";
    const char operation = call == "connect" ? 'C' : 'S';
    for (int size : {16, 28}) {
      program << "syscall::" << call << "*:entry /(probefunc == \"" << call
              << "\" || probefunc == \"" << call << "_nocancel\") && " << address << " != 0 && " << length
              << (size == 16 ? " >= 16 && " : " >= 28 && ") << length
              << (size == 16 ? " < 28" : " >= 28") << "/ { "
              << "this->sa = (uint8_t *)copyin(" << address << ", " << size << "); "
              << "printf(\"%llu|%d|%d|" << operation << "|\", (unsigned long long)(walltimestamp / 1000000), pid, (int)arg0); "
              << "printf(\"";
      for (int i = 0; i < size; ++i) program << "%02x";
      program << "\"";
      for (int i = 0; i < size; ++i) program << ", this->sa[" << i << "]";
      program << "); printf(\"\\n\"); }\n";
    }
    program << "syscall::" << call << "*:entry /(probefunc == \"" << call
            << "\" || probefunc == \"" << call << "_nocancel\") && (" << address << " == 0 || " << length
            << " < 16)/ { printf(\"%llu|%d|%d|" << operation
            << "|\\n\", (unsigned long long)(walltimestamp / 1000000), pid, (int)arg0); }\n";
  }
  // Track only sockets addressed to the DNS service. Payload capture is bounded
  // to the first 256 bytes of UDP-style sendto/recvfrom calls.
  program << "syscall::connect*:entry,syscall::sendto*:entry "
             "/(((probefunc == \"connect\" || probefunc == \"connect_nocancel\") && arg1 != 0 && arg2 >= 4) || "
             "((probefunc == \"sendto\" || probefunc == \"sendto_nocancel\") && arg4 != 0 && arg5 >= 4))/ { "
             "this->addr = (uint8_t *)copyin((probefunc == \"connect\" || probefunc == \"connect_nocancel\") ? arg1 : arg4, 4); "
             "dnsfd[pid, (int)arg0] = (this->addr[2] == 0 && this->addr[3] == 53 && "
             "(this->addr[1] == 2 || this->addr[1] == 30)) ? 1 : 0; }\n";
  auto payload = [&program](const char *pointer, const char *length, char kind) {
    program << "this->len = " << length << " > 256 ? 256 : " << length << "; "
            << "this->data = (uint8_t *)copyin(" << pointer << ", this->len); "
            << "printf(\"%llu|%d|%d|" << kind << "|%u|\", (unsigned long long)(walltimestamp / 1000000), pid, "
            << (kind == 'Q' ? "(int)arg0" : "self->fd") << ", (uint32_t)this->len); ";
    for (int start = 0; start < 256; start += 28) {
      const int count = std::min(28, 256 - start);
      program << "printf(\"";
      for (int j = 0; j < count; ++j) program << "%02x";
      program << "\"";
      for (int j = 0; j < count; ++j) {
        int i = start + j;
        program << ", this->len > " << i << " ? this->data[" << i << "] : 0";
      }
      program << "); ";
    }
    program << "printf(\"\\n\"); ";
  };
  program << "syscall::sendto*:entry /(probefunc == \"sendto\" || probefunc == \"sendto_nocancel\") && dnsfd[pid, (int)arg0] && arg1 != 0 && arg2 > 0/ { ";
  payload("arg1", "arg2", 'Q');
  program << "}\n";
  program << "syscall::recvfrom*:entry /(probefunc == \"recvfrom\" || probefunc == \"recvfrom_nocancel\")/ { self->buf = arg1; self->fd = (int)arg0; }\n";
  program << "syscall::recvfrom*:return /(probefunc == \"recvfrom\" || probefunc == \"recvfrom_nocancel\") && self->buf != 0 && errno == 0 && (int64_t)arg0 > 0 && dnsfd[pid, self->fd]/ { ";
  payload("self->buf", "arg0", 'A');
  program << "self->buf = 0; }\n";
  // Track newly created Internet sockets so a close can be reported after the
  // descriptor has disappeared, without borrowing a reused descriptor's data.
  program << "syscall::socket:entry { self->sfamily = arg0; self->stype = arg1 & 15; self->sproto = arg2; }\n"
             "syscall::socket:return /errno == 0 && (int64_t)arg0 >= 0 && "
             "(self->sfamily == 2 || self->sfamily == 30) && "
             "((self->stype == 1 && (self->sproto == 0 || self->sproto == 6)) || "
             "(self->stype == 2 && (self->sproto == 0 || self->sproto == 17)))/ { "
             "socketborn[pid, (int)arg0] = (unsigned long long)(walltimestamp / 1000000); "
             "socketmeta[pid, (int)arg0] = self->sfamily * 10 + self->stype; }\n"
             "syscall::close:entry /socketborn[pid, (int)arg0] != 0/ { "
             "printf(\"%llu|%d|%d|X|%llu|%d\\n\", (unsigned long long)(walltimestamp / 1000000), pid, (int)arg0, "
             "(unsigned long long)socketborn[pid, (int)arg0], (int)socketmeta[pid, (int)arg0]); "
             "socketborn[pid, (int)arg0] = 0; socketmeta[pid, (int)arg0] = 0; }\n"
             "syscall::close:entry { dnsfd[pid, (int)arg0] = 0; }\n"
             "syscall::dup2:entry { self->dupsrc = arg0 + 1; self->dupdst = arg1 + 1; }\n"
             "syscall::dup2:return /errno == 0 && self->dupsrc != self->dupdst/ { "
             "socketborn[pid, (int)arg0] = 0; socketmeta[pid, (int)arg0] = 0; dnsfd[pid, (int)arg0] = 0; }\n";
  return program.str();
}

std::string traced_endpoint(const std::string &hex, std::string &family) {
  if (hex.size() != 32 && hex.size() != 56) return {};
  unsigned char bytes[28] {};
  for (size_t i = 0; i < hex.size() / 2; ++i) {
    unsigned byte;
    if (sscanf(hex.substr(i * 2, 2).c_str(), "%2x", &byte) != 1) return {};
    bytes[i] = static_cast<unsigned char>(byte);
  }
  if (bytes[1] == AF_INET && hex.size() >= sizeof(sockaddr_in) * 2) {
    sockaddr_in addr {};
    memcpy(&addr, bytes, sizeof(addr));
    family = "IPv4";
    return endpoint(&addr.sin_addr, AF_INET, addr.sin_port);
  }
  if (bytes[1] == AF_INET6 && hex.size() >= sizeof(sockaddr_in6) * 2) {
    sockaddr_in6 addr {};
    memcpy(&addr, bytes, sizeof(addr));
    family = "IPv6";
    return endpoint(&addr.sin6_addr, AF_INET6, addr.sin6_port);
  }
  return {};
}

// XNU exposes raw SDT arguments: inpcb, tcpcb and the proposed new state.
// Kernel CTF may be unavailable, so this runs in a separate optional DTrace.
std::string tcp_trace_program() {
  std::ostringstream p;
  p << "BEGIN { printf(\"TCP_READY\\n\"); }\n"
       "tcp:::state-change /arg1 != 0 && arg2 != 0/ { "
       "this->inp = (struct inpcb *)arg1; this->tp = (struct tcpcb *)arg2; "
       "this->family = (this->inp->inp_vflag & 1) ? 4 : 6; "
       "this->lp = this->inp->inp_lport; this->rp = this->inp->inp_fport; "
       "this->l = (uint8_t *)&this->inp->inp_dependladdr.inp6_local; "
       "this->r = (uint8_t *)&this->inp->inp_dependfaddr.inp6_foreign; "
       "printf(\"%llu|%d|%d|%d|%d|%d|\", (unsigned long long)(walltimestamp / 1000000), "
       "this->family, ((this->lp & 255) << 8) | ((this->lp >> 8) & 255), "
       "((this->rp & 255) << 8) | ((this->rp >> 8) & 255), this->tp->t_state, (int)arg3); ";
  for (const char *address : {"this->l", "this->r"}) {
    p << "printf(\"";
    for (int i = 0; i < 16; ++i) p << "%02x";
    p << "\"";
    for (int i = 0; i < 16; ++i) p << ", " << address << "[" << i << "]";
    p << "); ";
  }
  p << "printf(\"\\n\"); }\n";
  return p.str();
}

bool spawn_trace(const std::string &program, pid_t &child, int &output, int &errors, std::string &error) {
  int out[2], err[2];
  if (pipe(out) != 0) { error = "Cannot create DTrace output pipe"; return false; }
  if (pipe(err) != 0) { close(out[0]); close(out[1]); error = "Cannot create DTrace error pipe"; return false; }
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_adddup2(&actions, out[1], STDOUT_FILENO);
  posix_spawn_file_actions_adddup2(&actions, err[1], STDERR_FILENO);
  for (int fd : {out[0], out[1], err[0], err[1]}) posix_spawn_file_actions_addclose(&actions, fd);
  char *args[] = {const_cast<char *>("/usr/sbin/dtrace"), const_cast<char *>("-q"),
                  const_cast<char *>("-n"), const_cast<char *>(program.c_str()), nullptr};
  int result = posix_spawn(&child, args[0], &actions, nullptr, args, environ);
  posix_spawn_file_actions_destroy(&actions);
  close(out[1]); close(err[1]);
  if (result != 0) {
    close(out[0]); close(err[0]); child = -1;
    error = std::string("Cannot start DTrace: ") + strerror(result);
    return false;
  }
  output = out[0]; errors = err[0];
  fcntl(output, F_SETFL, fcntl(output, F_GETFL) | O_NONBLOCK);
  fcntl(errors, F_SETFL, fcntl(errors, F_GETFL) | O_NONBLOCK);
  return true;
}

void index_tcp(Capture &c) {
  c.tcp_index.clear();
  for (const auto &[key, row] : c.previous) {
    if (row.protocol != "TCP") continue;
    auto [it, inserted] = c.tcp_index.emplace(std::make_pair(row.local, row.remote), key);
    if (!inserted) {
      if (!it->second.first) continue;
      const auto &other = c.previous.at(it->second);
      if (other.owner.pid != row.owner.pid || other.socket != row.socket) it->second = {0, -1};
    }
  }
}

void tcp_event(EventBatch &batch, const std::string &line, const Capture &c) {
  std::istringstream input(line);
  unsigned long long ms;
  int family, local_port, remote_port, old_state, new_state;
  char bar;
  if (!(input >> ms >> bar >> family >> bar >> local_port >> bar >> remote_port
              >> bar >> old_state >> bar >> new_state >> bar) ||
      (family != 4 && family != 6) || local_port < 0 || local_port > 65535 ||
      remote_port < 0 || remote_port > 65535) return;
  std::string addresses;
  if (!(input >> addresses) || addresses.size() != 64) return;
  unsigned char bytes[32];
  for (size_t i = 0; i < sizeof(bytes); ++i) {
    unsigned value;
    if (sscanf(addresses.substr(i * 2, 2).c_str(), "%2x", &value) != 1) return;
    bytes[i] = static_cast<unsigned char>(value);
  }
  const int af = family == 4 ? AF_INET : AF_INET6;
  Row row;
  row.fd = -1;
  row.protocol = "TCP";
  row.family = family == 4 ? "IPv4" : "IPv6";
  row.local = endpoint(bytes + (family == 4 ? 12 : 0), af, htons(local_port));
  row.remote = endpoint(bytes + 16 + (family == 4 ? 12 : 0), af, htons(remote_port));
  // TCP probes can fire on interrupt threads. Only attach an owner when a
  // unique earlier socket sample still matches the live socket identity.
  if (ms >= c.scan_ms) {
    const Row *match = nullptr;
    auto indexed = c.tcp_index.find({row.local, row.remote});
    if (indexed != c.tcp_index.end() && indexed->second.first) match = &c.previous.at(indexed->second);
    if (match && match->socket) {
      Owner owner = owner_for(match->owner.pid);
      Row live;
      if (owner.start == match->owner.start && socket_row(owner.pid, match->fd, owner, live) &&
          live.socket == match->socket && live.local == row.local && live.remote == row.remote) {
        row.owner = std::move(owner);
        row.fd = match->fd;
      }
    }
  }
  const char *direction = new_state == TSI_S_SYN_SENT ? "egress" :
                          new_state == TSI_S_SYN_RECEIVED ? "ingress" : "unknown";
  batch.events.push_back(event_for(row, "TCP STATE", "tcp:state-change", direction,
                                   std::string(tcp_state(old_state)) + " -> " + tcp_state(new_state), ms));
}

uint16_t dns_u16(const std::vector<unsigned char> &data, size_t offset) {
  return (static_cast<uint16_t>(data[offset]) << 8) | data[offset + 1];
}

bool dns_name(const std::vector<unsigned char> &data, size_t &offset, std::string &name) {
  size_t cursor = offset;
  bool jumped = false;
  for (size_t steps = 0; steps < 128 && cursor < data.size(); ++steps) {
    unsigned length = data[cursor++];
    if (length == 0) {
      if (!jumped) offset = cursor;
      return !name.empty();
    }
    if ((length & 0xc0) == 0xc0) {
      if (cursor >= data.size()) return false;
      size_t target = ((length & 0x3f) << 8) | data[cursor++];
      if (target >= data.size()) return false;
      if (!jumped) offset = cursor;
      jumped = true;
      cursor = target;
      continue;
    }
    if (length > 63 || cursor + length > data.size() || name.size() + length + 1 > 253) return false;
    if (!name.empty()) name += '.';
    for (unsigned i = 0; i < length; ++i) {
      unsigned char c = data[cursor++];
      if (!(std::isalnum(c) || c == '-' || c == '_')) return false;
      name += static_cast<char>(std::tolower(c));
    }
  }
  return false;
}

void dns_events(EventBatch &batch, const Row &row, uint64_t ms, char kind,
                const std::string &hex) {
  const auto separator = hex.find('|');
  if (separator == std::string::npos || separator > 3) return;
  unsigned length = 0;
  if (sscanf(hex.substr(0, separator).c_str(), "%u", &length) != 1 ||
      length < 12 || length > 256 || hex.size() < separator + 1 + length * 2) return;
  std::vector<unsigned char> data(length);
  for (size_t i = 0; i < length; ++i) {
    unsigned byte;
    if (sscanf(hex.substr(separator + 1 + i * 2, 2).c_str(), "%2x", &byte) != 1) return;
    data[i] = static_cast<unsigned char>(byte);
  }
  const bool response = (data[2] & 0x80) != 0;
  if (response != (kind == 'A') || dns_u16(data, 4) != 1 || (data[2] & 0x78) != 0) return;
  size_t offset = 12;
  std::string question;
  if (!dns_name(data, offset, question) || offset + 4 > data.size()) return;
  offset += 4;
  if (!response) {
    auto event = event_for(row, "DNS QUERY", "dtrace:syscall:sendto", "egress", "DNS query observed", ms);
    event.domain = rust::String(question);
    batch.events.push_back(std::move(event));
    return;
  }
  if ((data[3] & 0x0f) != 0 || (data[2] & 0x02) != 0) return;
  std::set<std::string> names {question};
  const unsigned answers = dns_u16(data, 6);
  for (unsigned i = 0; i < answers && offset < data.size(); ++i) {
    std::string name;
    if (!dns_name(data, offset, name) || offset + 10 > data.size()) return;
    unsigned type = dns_u16(data, offset), cls = dns_u16(data, offset + 2);
    uint32_t ttl = (static_cast<uint32_t>(dns_u16(data, offset + 4)) << 16) | dns_u16(data, offset + 6);
    unsigned size = dns_u16(data, offset + 8);
    offset += 10;
    if (offset + size > data.size()) return;
    if (cls == 1 && names.count(name)) {
      if (type == 5) {
        size_t target_offset = offset;
        std::string target;
        if (dns_name(data, target_offset, target) && target_offset <= offset + size) names.insert(target);
      } else if ((type == 1 && size == 4) || (type == 28 && size == 16)) {
        char ip[INET6_ADDRSTRLEN];
        if (inet_ntop(type == 1 ? AF_INET : AF_INET6, data.data() + offset, ip, sizeof(ip))) {
          auto event = event_for(row, "DNS RESPONSE", "dtrace:syscall:recvfrom", "ingress", "DNS response observed", ms);
          event.domain = rust::String(question);
          event.resolved_ip = rust::String(ip);
          event.dns_ttl = ttl;
          batch.events.push_back(std::move(event));
        }
      }
    }
    offset += size;
  }
}

}  // namespace

Snapshot collect_sockets() {
  Snapshot snapshot {};
  auto rows = sockets();
  std::map<uint64_t, uint32_t> counts;
  for (const auto &row : rows) if (row.socket) ++counts[row.socket];
  for (const auto &row : rows) {
    SocketRecord record {};
    record.protocol = rust::String(row.protocol);
    record.family = rust::String(row.family);
    record.local = rust::String(row.local);
    record.remote = rust::String(row.remote);
    record.state = rust::String(row.state);
    record.owner_count = row.socket ? counts[row.socket] : 1;
    set_owner(record, row.owner);
    snapshot.sockets.push_back(std::move(record));
  }
  return snapshot;
}

rust::String start_event_capture() {
  auto &c = capture();
  std::lock_guard<std::mutex> lock(c.mutex);
  if (c.started) return rust::String(c.error);
  c.started = true;
  for (const auto &row : sockets()) c.previous[{row.owner.pid, row.fd}] = row;
  c.last_scan = std::chrono::steady_clock::now();
  c.scan_ms = now_ms();
  index_tcp(c);
  if (!spawn_trace(trace_program(), c.child, c.output, c.errors, c.error)) return rust::String(c.error);
  spawn_trace(tcp_trace_program(), c.tcp_child, c.tcp_output, c.tcp_errors, c.tcp_error_log);
  return rust::String();
}

EventBatch poll_event_capture() {
  auto &c = capture();
  std::lock_guard<std::mutex> lock(c.mutex);
  EventBatch batch {};
  if (!c.started) {
    batch.coverage = "Event capture has not started.";
    return batch;
  }
  if (c.output >= 0) c.pending += read_available(c.output);
  if (c.errors >= 0) c.error_pending += read_available(c.errors);
  std::size_t error_end;
  while ((error_end = c.error_pending.find('\n')) != std::string::npos) {
    const auto message = c.error_pending.substr(0, error_end);
    c.error_pending.erase(0, error_end + 1);
    if (message.find("dtrace: description ") == 0 && message.find(" matched ") != std::string::npos) continue;
    if (message.find("dtrace: system integrity protection is on") == 0) continue;
    if (!message.empty() && c.error.size() < 8192) {
      if (c.error.empty()) c.error = "DTrace: " + message;
      else c.error += "\n" + message;
    }
  }
  if (c.child > 0 && waitpid(c.child, nullptr, WNOHANG) == c.child) {
    c.child = -1;
    if (c.error.empty() && !c.error_pending.empty()) c.error = "DTrace: " + c.error_pending;
    if (c.error.empty()) c.error = "DTrace exited; syscall capture is unavailable";
  }
  std::size_t end;
  while ((end = c.pending.find('\n')) != std::string::npos) {
    std::string line = c.pending.substr(0, end);
    c.pending.erase(0, end + 1);
    if (line == "READY") { c.ready = true; continue; }
    unsigned long long ms;
    unsigned pid;
    int fd;
    char operation;
    if (sscanf(line.c_str(), "%llu|%u|%d|%c", &ms, &pid, &fd, &operation) != 4) continue;
    const auto first = line.find('|');
    const auto second = first == std::string::npos ? first : line.find('|', first + 1);
    const auto separator = second == std::string::npos ? second : line.find('|', second + 1);
    if (operation == 'X') {
      unsigned long long born;
      int meta;
      if (separator == std::string::npos ||
          sscanf(line.c_str() + separator + 3, "%llu|%d", &born, &meta) != 2) continue;
      Owner owner = owner_for(pid);
      if (!owner.pid || owner.start / 1000 > born) continue;
      Row closed;
      closed.owner = owner;
      closed.fd = fd;
      closed.protocol = meta % 10 == 1 ? "TCP" : "UDP";
      closed.family = meta / 10 == 2 ? "IPv4" : "IPv6";
      closed.local = "unknown";
      closed.remote = "unknown";
      batch.events.push_back(event_for(closed, "SOCKET CLOSE REQUEST", "dtrace:syscall:close",
                                       "unknown", "close requested", ms));
      continue;
    }
    // Resolve each descriptor while it is still open. A sampled descriptor may
    // have been closed and reused since the last full scan.
    Row observed;
    Owner owner = owner_for(pid);
    if (!owner.pid || owner.start / 1000 > ms || !socket_row(pid, fd, owner, observed)) continue;
    Key key {pid, fd};
    auto old = c.previous.find(key);
    if (old != c.previous.end() &&
        (old->second.owner.start != owner.start ||
         (old->second.socket && observed.socket && old->second.socket != observed.socket))) {
      // The descriptor changed since the sample; an earlier event cannot be
      // safely associated with the newly opened socket.
      continue;
    }
    if (separator != std::string::npos && separator + 3 < line.size() &&
        operation != 'Q' && operation != 'A') {
      const auto remote = traced_endpoint(line.substr(separator + 3), observed.family);
      if (!remote.empty()) observed.remote = remote;
    }
    if (operation == 'Q' || operation == 'A') {
      if (separator != std::string::npos && separator + 3 < line.size())
        dns_events(batch, observed, ms, operation, line.substr(separator + 3));
      continue;
    }
    if (operation == 'C') batch.events.push_back(event_for(observed, "CONNECT ATTEMPT", "dtrace:syscall:connect", "egress", "attempt", ms));
    if (operation == 'S') batch.events.push_back(event_for(observed, "SENDTO", "dtrace:syscall:sendto", "egress", "send attempt", ms));
  }
  if (c.tcp_output >= 0) c.tcp_pending += read_available(c.tcp_output);
  if (c.tcp_errors >= 0) {
    const auto messages = read_available(c.tcp_errors);
    if (c.tcp_error_log.size() < 8192) c.tcp_error_log += messages;
    if (messages.find("error on enabled probe") != std::string::npos ||
        messages.find("failed to") != std::string::npos) {
      c.tcp_failed = true;
      c.tcp_ready = false;
      if (c.tcp_child > 0) kill(c.tcp_child, SIGTERM);
    }
  }
  if (c.tcp_child > 0 && waitpid(c.tcp_child, nullptr, WNOHANG) == c.tcp_child) {
    c.tcp_child = -1;
    c.tcp_ready = false;
  }
  while ((end = c.tcp_pending.find('\n')) != std::string::npos) {
    const std::string line = c.tcp_pending.substr(0, end);
    c.tcp_pending.erase(0, end + 1);
    if (line == "TCP_READY") { c.tcp_ready = c.tcp_child > 0 && !c.tcp_failed; continue; }
    if (c.tcp_ready) tcp_event(batch, line, c);
  }
  const auto now = std::chrono::steady_clock::now();
  if (now - c.last_scan >= std::chrono::milliseconds(450)) {
    std::map<Key, Row> current;
    for (auto &row : sockets()) current[{row.owner.pid, row.fd}] = std::move(row);
    for (const auto &[key, row] : current) {
      auto old = c.previous.find(key);
      if (!c.tcp_ready && old != c.previous.end() && row.protocol == "TCP" && old->second.protocol == "TCP" &&
          row.owner.start == old->second.owner.start && row.socket && row.socket == old->second.socket &&
          row.local == old->second.local && row.remote == old->second.remote && row.state != old->second.state) {
        batch.events.push_back(event_for(row, "TCP STATE", "macos:socket-sample", "unknown",
                                         old->second.state + " -> " + row.state, now_ms()));
      }
    }
    c.previous = std::move(current);
    index_tcp(c);
    c.last_scan = std::chrono::steady_clock::now();
    c.scan_ms = now_ms();
  }
  batch.error = rust::String(c.error);
  if (!c.ready && c.child > 0 && c.error.empty()) return batch;
  std::string coverage = c.tcp_ready
      ? "TCP state changes use the XNU TCP DTrace provider; owners may be unavailable for short-lived sockets. "
      : "TCP transitions are sampled from process sockets; short-lived states may be missed. ";
  coverage += c.ready && c.child > 0 && c.error.empty()
      ? "DTrace syscall capture is active. "
      : "DTrace syscall capture is unavailable, starting, or reporting errors. ";
  if (!c.tcp_ready && c.tcp_child <= 0 && !c.tcp_error_log.empty())
    coverage += "TCP DTrace diagnostics: " + c.tcp_error_log + " ";
  coverage += "SIP-protected processes may be invisible. DNS is limited to direct port 53 sendto/recvfrom payloads up to 256 bytes; resolver services and encrypted DNS cannot be attributed to the requesting process.";
  batch.coverage = rust::String(coverage);
  return batch;
}

}  // namespace portdog
