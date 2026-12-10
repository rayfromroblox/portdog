#pragma once

#include <linux/types.h>

enum PortdogEventKind {
  PORTDOG_EVENT_CONNECT = 1,
  PORTDOG_EVENT_SENDTO = 2,
  PORTDOG_EVENT_TCP_STATE = 3,
  PORTDOG_EVENT_CLOSE = 4,
  PORTDOG_EVENT_DNS_QUERY = 5,
  PORTDOG_EVENT_DNS_ANSWER = 6,
};

struct portdog_event {
  __u64 timestamp_ns;
  __u32 pid;
  __u32 tid;
  __u32 uid;
  __u32 kind;
  __s32 fd;
  __u16 family;
  __u16 protocol;
  __u16 local_port;
  __u16 remote_port;
  __u8 old_state;
  __u8 new_state;
  __u16 dns_type;
  __u16 resolved_family;
  __u32 dns_ttl;
  __u8 local[16];
  __u8 remote[16];
  __u8 resolved_ip[16];
  char domain[128];
  char comm[16];
};
