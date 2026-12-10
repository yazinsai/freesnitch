//go:build ignore

#include "vmlinux_minimal.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct flow_key {
    __u32 pid;
    __u16 family;
    __u16 proto;
    __u16 dport;
    __u16 pad;
    __u8 addr[16];
};

struct flow_val {
    __u64 bytes_in;
    __u64 bytes_out;
    char comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct flow_key);
    __type(value, struct flow_val);
} traffic_map SEC(".maps");

static __always_inline int is_ipv4_ignored(__be32 addr) {
    // Unspecified 0.0.0.0 or loopback 127.0.0.0/8 (network byte order: first byte in low 8 bits on little-endian)
    __u8 first = (__u8)(addr & 0xff);
    return addr == 0 || first == 127;
}

static __always_inline int is_ipv6_v4mapped(const __u8 addr[16]) {
    // ::ffff:a.b.c.d
    return addr[0] == 0 && addr[1] == 0 && addr[2] == 0 && addr[3] == 0 &&
           addr[4] == 0 && addr[5] == 0 && addr[6] == 0 && addr[7] == 0 &&
           addr[8] == 0 && addr[9] == 0 && addr[10] == 0xff && addr[11] == 0xff;
}

static __always_inline int is_ipv6_ignored(const __u8 addr[16]) {
    // Unspecified :: or loopback ::1
    __u8 or_first15 = addr[0] | addr[1] | addr[2] | addr[3] |
                      addr[4] | addr[5] | addr[6] | addr[7] |
                      addr[8] | addr[9] | addr[10] | addr[11] |
                      addr[12] | addr[13] | addr[14];
    if (or_first15 == 0 && (addr[15] == 0 || addr[15] == 1)) {
        return 1;
    }
    return 0;
}

static __always_inline void record_v4(__u16 proto, __be32 daddr, __be16 dport, __u64 bytes, int is_out) {
    if (bytes == 0 || is_ipv4_ignored(daddr)) {
        return;
    }

    struct flow_key key = {};
    key.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    key.family = AF_INET;
    key.proto = proto;
    key.dport = bpf_ntohs(dport);
    key.addr[0] = (__u8)(daddr & 0xff);
    key.addr[1] = (__u8)((daddr >> 8) & 0xff);
    key.addr[2] = (__u8)((daddr >> 16) & 0xff);
    key.addr[3] = (__u8)((daddr >> 24) & 0xff);

    struct flow_val *val = bpf_map_lookup_elem(&traffic_map, &key);
    if (val) {
        if (is_out) {
            __sync_fetch_and_add(&val->bytes_out, bytes);
        } else {
            __sync_fetch_and_add(&val->bytes_in, bytes);
        }
        return;
    }

    struct flow_val init = {};
    if (is_out) {
        init.bytes_out = bytes;
    } else {
        init.bytes_in = bytes;
    }
    bpf_get_current_comm(init.comm, sizeof(init.comm));
    bpf_map_update_elem(&traffic_map, &key, &init, BPF_ANY);
}

static __always_inline void record_v6(__u16 proto, const __u8 daddr[16], __be16 dport, __u64 bytes, int is_out) {
    if (bytes == 0) {
        return;
    }

    if (is_ipv6_v4mapped(daddr)) {
        __be32 v4 = ((__be32)daddr[12]) |
                    ((__be32)daddr[13] << 8) |
                    ((__be32)daddr[14] << 16) |
                    ((__be32)daddr[15] << 24);
        record_v4(proto, v4, dport, bytes, is_out);
        return;
    }

    if (is_ipv6_ignored(daddr)) {
        return;
    }

    struct flow_key key = {};
    key.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    key.family = AF_INET6;
    key.proto = proto;
    key.dport = bpf_ntohs(dport);
    __builtin_memcpy(key.addr, daddr, 16);

    struct flow_val *val = bpf_map_lookup_elem(&traffic_map, &key);
    if (val) {
        if (is_out) {
            __sync_fetch_and_add(&val->bytes_out, bytes);
        } else {
            __sync_fetch_and_add(&val->bytes_in, bytes);
        }
        return;
    }

    struct flow_val init = {};
    if (is_out) {
        init.bytes_out = bytes;
    } else {
        init.bytes_in = bytes;
    }
    bpf_get_current_comm(init.comm, sizeof(init.comm));
    bpf_map_update_elem(&traffic_map, &key, &init, BPF_ANY);
}

static __always_inline void record_from_sock(struct sock *sk, __u16 proto, __u64 bytes, int is_out) {
    if (!sk || bytes == 0) {
        return;
    }

    __u16 family = 0;
    CORE_READ(&family, &sk->__sk_common.skc_family);

    __be16 dport = 0;
    CORE_READ(&dport, &sk->__sk_common.skc_dport);

    if (family == AF_INET) {
        __be32 daddr = 0;
        CORE_READ(&daddr, &sk->__sk_common.skc_daddr);
        record_v4(proto, daddr, dport, bytes, is_out);
    } else if (family == AF_INET6) {
        struct in6_addr v6 = {};
        CORE_READ(&v6, &sk->__sk_common.skc_v6_daddr);
        record_v6(proto, v6.in6_u.u6_addr8, dport, bytes, is_out);
    }
}

SEC("fexit/tcp_sendmsg")
int tcp_sendmsg_exit(unsigned long long *ctx) {
    struct sock *sk = (struct sock *)ctx[0];
    int ret = (int)ctx[3];
    if (ret <= 0) {
        return 0;
    }
    record_from_sock(sk, IPPROTO_TCP, (__u64)ret, 1);
    return 0;
}

SEC("fentry/tcp_cleanup_rbuf")
int tcp_cleanup_rbuf_entry(unsigned long long *ctx) {
    struct sock *sk = (struct sock *)ctx[0];
    int copied = (int)ctx[1];
    if (copied <= 0) {
        return 0;
    }
    record_from_sock(sk, IPPROTO_TCP, (__u64)copied, 0);
    return 0;
}

static __always_inline int read_msg_v4(struct msghdr *msg, __be32 *out_addr, __be16 *out_port) {
    if (!msg) {
        return 0;
    }
    void *name = 0;
    int namelen = 0;
    CORE_READ(&name, &msg->msg_name);
    CORE_READ(&namelen, &msg->msg_namelen);
    if (!name || namelen < (int)sizeof(struct sockaddr_in)) {
        return 0;
    }
    struct sockaddr_in sin = {};
    if (bpf_probe_read_kernel(&sin, sizeof(sin), name) != 0) {
        return 0;
    }
    if (sin.sin_family != AF_INET) {
        return 0;
    }
    *out_addr = sin.sin_addr.s_addr;
    *out_port = sin.sin_port;
    return 1;
}

static __always_inline int read_msg_v6(struct msghdr *msg, __u8 out_addr[16], __be16 *out_port) {
    if (!msg) {
        return 0;
    }
    void *name = 0;
    int namelen = 0;
    CORE_READ(&name, &msg->msg_name);
    CORE_READ(&namelen, &msg->msg_namelen);
    if (!name || namelen < (int)sizeof(struct sockaddr_in6)) {
        return 0;
    }
    struct sockaddr_in6 sin6 = {};
    if (bpf_probe_read_kernel(&sin6, sizeof(sin6), name) != 0) {
        return 0;
    }
    if (sin6.sin6_family != AF_INET6) {
        return 0;
    }
    __builtin_memcpy(out_addr, sin6.sin6_addr.in6_u.u6_addr8, 16);
    *out_port = sin6.sin6_port;
    return 1;
}

SEC("fexit/udp_sendmsg")
int udp_sendmsg_exit(unsigned long long *ctx) {
    struct sock *sk = (struct sock *)ctx[0];
    struct msghdr *msg = (struct msghdr *)ctx[1];
    int ret = (int)ctx[3];
    if (ret <= 0) {
        return 0;
    }

    __be32 daddr = 0;
    __be16 dport = 0;
    if (read_msg_v4(msg, &daddr, &dport)) {
        record_v4(IPPROTO_UDP, daddr, dport, (__u64)ret, 1);
        return 0;
    }
    record_from_sock(sk, IPPROTO_UDP, (__u64)ret, 1);
    return 0;
}

SEC("fexit/udpv6_sendmsg")
int udpv6_sendmsg_exit(unsigned long long *ctx) {
    struct sock *sk = (struct sock *)ctx[0];
    struct msghdr *msg = (struct msghdr *)ctx[1];
    int ret = (int)ctx[3];
    if (ret <= 0) {
        return 0;
    }

    __u8 daddr[16] = {};
    __be16 dport = 0;
    if (read_msg_v6(msg, daddr, &dport)) {
        // udpv6_sendmsg delegates IPv4-mapped destinations directly to udp_sendmsg.
        // Skip here to prevent double-counting.
        if (is_ipv6_v4mapped(daddr)) {
            return 0;
        }
        record_v6(IPPROTO_UDP, daddr, dport, (__u64)ret, 1);
        return 0;
    }

    if (!sk) {
        return 0;
    }
    struct in6_addr v6 = {};
    CORE_READ(&v6, &sk->__sk_common.skc_v6_daddr);
    if (is_ipv6_v4mapped(v6.in6_u.u6_addr8)) {
        return 0;
    }
    CORE_READ(&dport, &sk->__sk_common.skc_dport);
    record_v6(IPPROTO_UDP, v6.in6_u.u6_addr8, dport, (__u64)ret, 1);
    return 0;
}

SEC("fexit/udp_recvmsg")
int udp_recvmsg_exit(unsigned long long *ctx) {
    struct sock *sk = (struct sock *)ctx[0];
    struct msghdr *msg = (struct msghdr *)ctx[1];
    int flags = (int)ctx[3];
    int ret = (int)ctx[4];
    if (ret <= 0 || (flags & MSG_PEEK)) {
        return 0;
    }

    __be32 saddr = 0;
    __be16 sport = 0;
    if (read_msg_v4(msg, &saddr, &sport)) {
        record_v4(IPPROTO_UDP, saddr, sport, (__u64)ret, 0);
        return 0;
    }
    record_from_sock(sk, IPPROTO_UDP, (__u64)ret, 0);
    return 0;
}

SEC("fexit/udpv6_recvmsg")
int udpv6_recvmsg_exit(unsigned long long *ctx) {
    struct sock *sk = (struct sock *)ctx[0];
    struct msghdr *msg = (struct msghdr *)ctx[1];
    int flags = (int)ctx[3];
    int ret = (int)ctx[4];
    if (ret <= 0 || (flags & MSG_PEEK)) {
        return 0;
    }

    __u8 saddr[16] = {};
    __be16 sport = 0;
    if (read_msg_v6(msg, saddr, &sport)) {
        record_v6(IPPROTO_UDP, saddr, sport, (__u64)ret, 0);
        return 0;
    }
    record_from_sock(sk, IPPROTO_UDP, (__u64)ret, 0);
    return 0;
}
