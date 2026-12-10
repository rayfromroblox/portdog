#include <linux/bpf.h>
#include <linux/socket.h>
#include <linux/types.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include "portdog/events.h"

#define PORTDOG_AF_INET 2
#define PORTDOG_AF_INET6 10

struct trace_entry {
  __u16 type;
  __u8 flags;
  __u8 preempt_count;
  __s32 pid;
} __attribute__((preserve_access_index));

struct syscall_trace_enter {
  struct trace_entry ent;
  int nr;
  unsigned long args[6];
} __attribute__((preserve_access_index));

struct syscall_trace_exit {
  struct trace_entry ent;
  int nr;
  long ret;
} __attribute__((preserve_access_index));

struct trace_event_raw_inet_sock_set_state {
  struct trace_entry ent;
  const void *skaddr;
  int oldstate;
  int newstate;
  __u16 sport;
  __u16 dport;
  __u16 family;
  __u16 protocol;
  __u8 saddr[4];
  __u8 daddr[4];
  __u8 saddr_v6[16];
  __u8 daddr_v6[16];
} __attribute__((preserve_access_index));

struct socket_key {
  __u32 pid;
  __s32 fd;
};

struct socket_meta {
  __u16 family;
  __u16 type;
  __u16 protocol;
  __u16 remote_port;
  __u8 remote[16];
  __u8 has_remote;
};

struct pending_receive {
  __u64 buffer;
  __u32 length;
  __s32 fd;
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u64);
  __type(value, struct socket_meta);
} pending_sockets SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 16384);
  __type(key, struct socket_key);
  __type(value, struct socket_meta);
} socket_info SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 4096);
  __type(key, __u64);
  __type(value, struct pending_receive);
} pending_receives SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 20);
} events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} events_lost SEC(".maps");

struct user_sockaddr_in {
  __u16 family;
  __u16 port;
  __u32 addr;
};

struct user_sockaddr_in6 {
  __u16 family;
  __u16 port;
  __u32 flowinfo;
  __u8 addr[16];
  __u32 scope_id;
};

static __always_inline void count_lost_event(void) {
  __u32 key = 0;
  __u64 *count = bpf_map_lookup_elem(&events_lost, &key);
  if (count)
    __sync_fetch_and_add(count, 1);
}

static __always_inline struct portdog_event *new_event(__u32 kind, __s32 fd) {
  struct portdog_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
  if (!event) {
    count_lost_event();
    return 0;
  }
  __builtin_memset(event, 0, sizeof(*event));
  __u64 id = bpf_get_current_pid_tgid();
  event->timestamp_ns = bpf_ktime_get_ns();
  event->pid = id >> 32;
  event->tid = (__u32)id;
  event->uid = (__u32)bpf_get_current_uid_gid();
  event->kind = kind;
  event->fd = fd;
  bpf_get_current_comm(event->comm, sizeof(event->comm));
  return event;
}

static __always_inline __u16 socket_protocol(const struct socket_meta *meta) {
  if (meta->protocol)
    return meta->protocol;
  if (meta->type == 1)
    return 6;
  if (meta->type == 2)
    return 17;
  return 0;
}

struct dns_header {
  __be16 id;
  __be16 flags;
  __be16 questions;
  __be16 answers;
  __be16 authority;
  __be16 additional;
};

struct dns_answer_header {
  __be16 type;
  __be16 class;
  __be32 ttl;
  __be16 length;
};

static __always_inline int parse_dns_question(__u64 data, __u32 length, __u32 prefix,
                                               int response, char *name, __u32 name_size,
                                               __u16 *question_type, __u16 *answer_count,
                                               __u32 *answer_offset) {
  struct dns_header header = {};
  if (length < prefix + sizeof(header) ||
      bpf_probe_read_user(&header, sizeof(header), (void *)(data + prefix)))
    return 0;

  const __u16 flags = bpf_ntohs(header.flags);
  if (((flags & 0x8000) != 0) != (response != 0) || bpf_ntohs(header.questions) == 0)
    return 0;

  __u32 offset = prefix + sizeof(header);
  __u32 used = 0;
  int terminated = 0;
  for (int label_index = 0; label_index < 32; ++label_index) {
    __u8 label_length = 0;
    if (offset >= length ||
        bpf_probe_read_user(&label_length, sizeof(label_length), (void *)(data + offset)))
      return 0;
    ++offset;
    if (label_length == 0) {
      terminated = 1;
      break;
    }
    if ((label_length & 0xc0) != 0 || label_length > 63 || offset + label_length > length)
      return 0;
    if (used != 0) {
      if (used + 1 >= name_size)
        return 0;
      name[used++] = '.';
    }
    if (used + label_length >= name_size ||
        bpf_probe_read_user(name + used, label_length, (void *)(data + offset)))
      return 0;
    used += label_length;
    offset += label_length;
  }
  if (!terminated || offset + 4 > length)
    return 0;
  name[used] = 0;

  __be16 type = 0;
  if (bpf_probe_read_user(&type, sizeof(type), (void *)(data + offset)))
    return 0;
  if (question_type)
    *question_type = bpf_ntohs(type);
  if (answer_count)
    *answer_count = bpf_ntohs(header.answers);
  if (answer_offset)
    *answer_offset = offset + 4;
  return 1;
}

static __always_inline int skip_dns_name(__u64 data, __u32 length, __u32 start, __u32 *after) {
  __u32 offset = start;
  for (int label_index = 0; label_index < 64; ++label_index) {
    __u8 label_length = 0;
    if (offset >= length ||
        bpf_probe_read_user(&label_length, sizeof(label_length), (void *)(data + offset)))
      return 0;
    if ((label_length & 0xc0) == 0xc0) {
      if (offset + 2 > length)
        return 0;
      *after = offset + 2;
      return 1;
    }
    if (label_length == 0) {
      *after = offset + 1;
      return 1;
    }
    if ((label_length & 0xc0) != 0 || label_length > 63 || offset + 1 + label_length > length)
      return 0;
    offset += 1 + label_length;
  }
  return 0;
}

static __always_inline int emit_dns_answers(__u64 data, __u32 length, __u32 prefix,
                                             __s32 fd, const struct socket_meta *meta) {
  char domain[128] = {};
  __u16 answer_count = 0;
  __u32 offset = 0;
  if (!parse_dns_question(data, length, prefix, 1, domain, sizeof(domain),
                          0, &answer_count, &offset))
    return 0;

  int emitted = 0;
  for (int answer_index = 0; answer_index < 8; ++answer_index) {
    if (answer_index >= answer_count)
      break;
    if (!skip_dns_name(data, length, offset, &offset))
      return emitted;
    struct dns_answer_header answer = {};
    if (offset + sizeof(answer) > length ||
        bpf_probe_read_user(&answer, sizeof(answer), (void *)(data + offset)))
      return emitted;
    const __u16 type = bpf_ntohs(answer.type);
    const __u16 rr_class = bpf_ntohs(answer.class);
    const __u16 rd_length = bpf_ntohs(answer.length);
    const __u32 data_offset = offset + sizeof(answer);
    if (data_offset + rd_length > length)
      return emitted;

    if (rr_class == 1 && ((type == 1 && rd_length == 4) || (type == 28 && rd_length == 16))) {
      struct portdog_event *event = new_event(PORTDOG_EVENT_DNS_ANSWER, fd);
      if (!event)
        return emitted;
      event->domain[0] = 0;
      __builtin_memcpy(event->domain, domain, sizeof(domain));
      event->dns_type = type;
      event->dns_ttl = bpf_ntohl(answer.ttl);
      event->resolved_family = type == 1 ? PORTDOG_AF_INET : PORTDOG_AF_INET6;
      if (bpf_probe_read_user(event->resolved_ip, rd_length, (void *)(data + data_offset))) {
        bpf_ringbuf_discard(event, 0);
        return emitted;
      }
      if (meta) {
        event->family = meta->family;
        event->protocol = socket_protocol(meta);
        event->remote_port = meta->remote_port;
        __builtin_memcpy(event->remote, meta->remote, sizeof(event->remote));
      }
      bpf_ringbuf_submit(event, 0);
      ++emitted;
    }
    offset = data_offset + rd_length;
  }
  return emitted;
}

static __always_inline int mark_dns_query(struct portdog_event *event, __u64 data,
                                           __u32 length, __u32 prefix) {
  __u16 question_type = 0;
  if (!parse_dns_question(data, length, prefix, 0, event->domain, sizeof(event->domain),
                          &question_type, 0, 0))
    return 0;
  event->kind = PORTDOG_EVENT_DNS_QUERY;
  event->dns_type = question_type;
  return 1;
}

SEC("tracepoint/syscalls/sys_enter_socket")
int on_socket(struct syscall_trace_enter *ctx) {
  unsigned long args[6] = {};
  if (bpf_core_read(args, sizeof(args), &ctx->args))
    return 0;
  struct socket_meta meta = {};
  meta.family = args[0];
  meta.type = args[1] & 0xf;
  meta.protocol = args[2];
  __u64 id = bpf_get_current_pid_tgid();
  bpf_map_update_elem(&pending_sockets, &id, &meta, BPF_ANY);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_socket")
int on_socket_result(struct syscall_trace_exit *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  struct socket_meta *meta = bpf_map_lookup_elem(&pending_sockets, &id);
  if (!meta)
    return 0;
  long fd = BPF_CORE_READ(ctx, ret);
  if (fd >= 0) {
    struct socket_key key = {.pid = id >> 32, .fd = fd};
    bpf_map_update_elem(&socket_info, &key, meta, BPF_ANY);
  }
  bpf_map_delete_elem(&pending_sockets, &id);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int on_connect(struct syscall_trace_enter *ctx) {
  unsigned long args[6] = {};
  if (bpf_core_read(args, sizeof(args), &ctx->args))
    return 0;
  __u64 addr_ptr = args[1];
  __u64 addr_len = args[2];
  if (!addr_ptr || addr_len < sizeof(__u16))
    return 0;
  __u16 family = 0;
  if (bpf_probe_read_user(&family, sizeof(family), (void *)addr_ptr))
    return 0;
  __s32 fd = args[0];
  __u64 id = bpf_get_current_pid_tgid();
  struct socket_key key = {.pid = id >> 32, .fd = fd};
  struct socket_meta *meta = bpf_map_lookup_elem(&socket_info, &key);
  struct portdog_event *event = new_event(PORTDOG_EVENT_CONNECT, fd);
  if (!event)
    return 0;
  event->family = family;
  if (meta)
    event->protocol = socket_protocol(meta);
  if (family == PORTDOG_AF_INET && addr_len >= sizeof(struct user_sockaddr_in)) {
    struct user_sockaddr_in addr = {};
    if (bpf_probe_read_user(&addr, sizeof(addr), (void *)addr_ptr)) {
      bpf_ringbuf_discard(event, 0);
      return 0;
    }
    event->remote_port = bpf_ntohs(addr.port);
    __builtin_memcpy(event->remote, &addr.addr, sizeof(addr.addr));
    if (meta) {
      meta->family = family;
      meta->remote_port = event->remote_port;
      __builtin_memcpy(meta->remote, event->remote, 4);
      meta->has_remote = 1;
    } else {
      struct socket_meta created = {};
      created.family = family;
      created.remote_port = event->remote_port;
      __builtin_memcpy(created.remote, event->remote, 4);
      created.has_remote = 1;
      bpf_map_update_elem(&socket_info, &key, &created, BPF_ANY);
    }
  } else if (family == PORTDOG_AF_INET6 && addr_len >= sizeof(struct user_sockaddr_in6)) {
    struct user_sockaddr_in6 addr = {};
    if (bpf_probe_read_user(&addr, sizeof(addr), (void *)addr_ptr)) {
      bpf_ringbuf_discard(event, 0);
      return 0;
    }
    event->remote_port = bpf_ntohs(addr.port);
    __builtin_memcpy(event->remote, addr.addr, sizeof(addr.addr));
    if (meta) {
      meta->family = family;
      meta->remote_port = event->remote_port;
      __builtin_memcpy(meta->remote, event->remote, 16);
      meta->has_remote = 1;
    } else {
      struct socket_meta created = {};
      created.family = family;
      created.remote_port = event->remote_port;
      __builtin_memcpy(created.remote, event->remote, 16);
      created.has_remote = 1;
      bpf_map_update_elem(&socket_info, &key, &created, BPF_ANY);
    }
  } else {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }
  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int on_sendto(struct syscall_trace_enter *ctx) {
  unsigned long args[6] = {};
  if (bpf_core_read(args, sizeof(args), &ctx->args))
    return 0;
  __u64 addr_ptr = args[4];
  __u64 addr_len = args[5];
  __s32 fd = args[0];
  __u64 data_ptr = args[1];
  __u64 data_len = args[2];
  __u64 id = bpf_get_current_pid_tgid();
  struct socket_key key = {.pid = id >> 32, .fd = fd};
  struct socket_meta *meta = bpf_map_lookup_elem(&socket_info, &key);
  __u16 family = 0;
  __u16 remote_port = 0;
  __u8 remote[16] = {};

  if (addr_ptr) {
    if (addr_len < sizeof(__u16) ||
        bpf_probe_read_user(&family, sizeof(family), (void *)addr_ptr))
      return 0;
    if (family == PORTDOG_AF_INET && addr_len >= sizeof(struct user_sockaddr_in)) {
      struct user_sockaddr_in addr = {};
      if (bpf_probe_read_user(&addr, sizeof(addr), (void *)addr_ptr))
        return 0;
      remote_port = bpf_ntohs(addr.port);
      __builtin_memcpy(remote, &addr.addr, sizeof(addr.addr));
    } else if (family == PORTDOG_AF_INET6 && addr_len >= sizeof(struct user_sockaddr_in6)) {
      struct user_sockaddr_in6 addr = {};
      if (bpf_probe_read_user(&addr, sizeof(addr), (void *)addr_ptr))
        return 0;
      remote_port = bpf_ntohs(addr.port);
      __builtin_memcpy(remote, addr.addr, sizeof(addr.addr));
    } else {
      return 0;
    }
  } else if (meta && meta->has_remote) {
    family = meta->family;
    remote_port = meta->remote_port;
    __builtin_memcpy(remote, meta->remote, sizeof(remote));
  } else {
    return 0;
  }

  if (meta) {
    meta->family = family;
    meta->remote_port = remote_port;
    __builtin_memcpy(meta->remote, remote, sizeof(remote));
    meta->has_remote = 1;
  } else {
    struct socket_meta created = {};
    created.family = family;
    created.type = addr_ptr ? 2 : 0;
    created.protocol = addr_ptr ? 17 : 0;
    created.remote_port = remote_port;
    __builtin_memcpy(created.remote, remote, sizeof(remote));
    created.has_remote = 1;
    bpf_map_update_elem(&socket_info, &key, &created, BPF_ANY);
    meta = bpf_map_lookup_elem(&socket_info, &key);
  }

  struct portdog_event *event = new_event(PORTDOG_EVENT_SENDTO, fd);
  if (!event)
    return 0;
  event->family = family;
  event->protocol = meta ? socket_protocol(meta) : 0;
  event->remote_port = remote_port;
  __builtin_memcpy(event->remote, remote, sizeof(remote));

  if (remote_port == 53 && data_len <= 512) {
    __u32 prefix = event->protocol == 6 ? 2 : 0;
    int parsed = mark_dns_query(event, data_ptr, data_len, prefix);
    if (!parsed && event->protocol == 0 && mark_dns_query(event, data_ptr, data_len, 2)) {
      event->protocol = 6;
    } else if (parsed && event->protocol == 0) {
      event->protocol = 17;
    }
  }
  bpf_ringbuf_submit(event, 0);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int on_recvfrom(struct syscall_trace_enter *ctx) {
  unsigned long args[6] = {};
  if (bpf_core_read(args, sizeof(args), &ctx->args))
    return 0;
  __u64 id = bpf_get_current_pid_tgid();
  __s32 fd = args[0];
  struct socket_key socket = {.pid = id >> 32, .fd = fd};
  struct socket_meta *meta = bpf_map_lookup_elem(&socket_info, &socket);
  if (!meta || meta->remote_port != 53 || args[2] == 0)
    return 0;
  struct pending_receive pending = {
      .buffer = args[1],
      .length = args[2] > 512 ? 512 : args[2],
      .fd = fd,
  };
  bpf_map_update_elem(&pending_receives, &id, &pending, BPF_ANY);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_recvfrom")
int on_recvfrom_result(struct syscall_trace_exit *ctx) {
  __u64 id = bpf_get_current_pid_tgid();
  struct pending_receive *stored = bpf_map_lookup_elem(&pending_receives, &id);
  if (!stored)
    return 0;
  struct pending_receive pending = *stored;
  bpf_map_delete_elem(&pending_receives, &id);
  long received = BPF_CORE_READ(ctx, ret);
  if (received <= 0 || received > pending.length)
    return 0;
  struct socket_key socket = {.pid = id >> 32, .fd = pending.fd};
  struct socket_meta *meta = bpf_map_lookup_elem(&socket_info, &socket);
  __u32 prefix = meta && meta->protocol == 6 ? 2 : 0;
  if (!emit_dns_answers(pending.buffer, received, prefix, pending.fd, meta) && prefix == 0) {
    emit_dns_answers(pending.buffer, received, 2, pending.fd, meta);
  }
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_close")
int on_close(struct syscall_trace_enter *ctx) {
  unsigned long args[6] = {};
  if (bpf_core_read(args, sizeof(args), &ctx->args))
    return 0;
  __u64 id = bpf_get_current_pid_tgid();
  struct socket_key key = {.pid = id >> 32, .fd = (__s32)args[0]};
  struct socket_meta *meta = bpf_map_lookup_elem(&socket_info, &key);
  if (!meta)
    return 0;
  if (meta->has_remote) {
    struct portdog_event *event = new_event(PORTDOG_EVENT_CLOSE, key.fd);
    if (event) {
      event->family = meta->family;
      event->protocol = socket_protocol(meta);
      event->remote_port = meta->remote_port;
      __builtin_memcpy(event->remote, meta->remote, sizeof(event->remote));
      bpf_ringbuf_submit(event, 0);
    }
  }
  bpf_map_delete_elem(&socket_info, &key);
  return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int on_tcp_state(struct trace_event_raw_inet_sock_set_state *ctx) {
  struct portdog_event *event = new_event(PORTDOG_EVENT_TCP_STATE, -1);
  if (!event)
    return 0;
  event->family = BPF_CORE_READ(ctx, family);
  event->protocol = BPF_CORE_READ(ctx, protocol);
  event->old_state = BPF_CORE_READ(ctx, oldstate);
  event->new_state = BPF_CORE_READ(ctx, newstate);
  event->local_port = BPF_CORE_READ(ctx, sport);
  event->remote_port = BPF_CORE_READ(ctx, dport);
  if (event->family == PORTDOG_AF_INET) {
    bpf_core_read(event->local, 4, &ctx->saddr);
    bpf_core_read(event->remote, 4, &ctx->daddr);
  } else if (event->family == PORTDOG_AF_INET6) {
    bpf_core_read(event->local, 16, &ctx->saddr_v6);
    bpf_core_read(event->remote, 16, &ctx->daddr_v6);
  } else {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }
  bpf_ringbuf_submit(event, 0);
  return 0;
}

char LICENSE[] SEC("license") = "GPL";
