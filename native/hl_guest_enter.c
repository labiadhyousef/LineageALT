#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/prctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef CAP_CHECKPOINT_RESTORE
#define CAP_CHECKPOINT_RESTORE 40
#endif
#ifndef CAP_BPF
#define CAP_BPF 39
#endif
#ifndef CAP_PERFMON
#define CAP_PERFMON 38
#endif
#ifndef CAP_AUDIT_READ
#define CAP_AUDIT_READ 37
#endif
#ifndef CAP_BLOCK_SUSPEND
#define CAP_BLOCK_SUSPEND 36
#endif
#ifndef CAP_WAKE_ALARM
#define CAP_WAKE_ALARM 35
#endif
#ifndef CAP_SYSLOG
#define CAP_SYSLOG 34
#endif
#ifndef CAP_MAC_ADMIN
#define CAP_MAC_ADMIN 33
#endif
#ifndef CAP_MAC_OVERRIDE
#define CAP_MAC_OVERRIDE 32
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_CLEAR_ALL
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif
#ifndef HL_CAP_LAST_CAP
#define HL_CAP_LAST_CAP 40
#endif

#define LAUNCHER_DOMAIN "u:r:hl_launcher:s0"
#define CAPBIT(c) (UINT64_C(1) << (c))
#define CAPBIT2(c) (UINT64_C(1) << ((c) - 32))
#define NOCAPS UINT64_C(0)

typedef struct {
    const char *name;
    const char *domain;
    const char *program;
    uint64_t cap_lo;
    uint64_t cap_hi;
} Target;

static const uint64_t kZygoteBaseCaps =
    CAPBIT(CAP_CHOWN) | CAPBIT(CAP_DAC_OVERRIDE) | CAPBIT(CAP_DAC_READ_SEARCH) |
    CAPBIT(CAP_FOWNER) | CAPBIT(CAP_SETGID) | CAPBIT(CAP_SETUID) | CAPBIT(CAP_SYS_ADMIN) |
    CAPBIT(CAP_SETPCAP);

static const uint64_t kSystemServerCaps =
    CAPBIT(CAP_KILL) | CAPBIT(CAP_NET_BIND_SERVICE) | CAPBIT(CAP_NET_BROADCAST) |
    CAPBIT(CAP_NET_ADMIN) | CAPBIT(CAP_NET_RAW) | CAPBIT(CAP_IPC_LOCK) |
    CAPBIT(CAP_SYS_BOOT) | CAPBIT(CAP_SYS_NICE) | CAPBIT(CAP_SYS_TIME) |
    CAPBIT(CAP_SYS_TTY_CONFIG);

static const uint64_t kZygoteCapLo = kZygoteBaseCaps | kSystemServerCaps;
static const uint64_t kZygoteCapHi = CAPBIT2(CAP_WAKE_ALARM) | CAPBIT2(CAP_BLOCK_SUSPEND);

static const uint64_t kVoldCaps = CAPBIT(CAP_CHOWN) | CAPBIT(CAP_DAC_OVERRIDE) |
    CAPBIT(CAP_DAC_READ_SEARCH) | CAPBIT(CAP_FOWNER) | CAPBIT(CAP_FSETID) |
    CAPBIT(CAP_SYS_CHROOT);

static const uint64_t kInstalldCaps = CAPBIT(CAP_CHOWN) | CAPBIT(CAP_DAC_OVERRIDE) |
    CAPBIT(CAP_DAC_READ_SEARCH) | CAPBIT(CAP_FOWNER) | CAPBIT(CAP_FSETID) |
    CAPBIT(CAP_KILL) | CAPBIT(CAP_SETGID) | CAPBIT(CAP_SETUID) |
    CAPBIT(CAP_SYS_ADMIN);

static const uint64_t kArtdCaps = CAPBIT(CAP_CHOWN) | CAPBIT(CAP_DAC_OVERRIDE) |
    CAPBIT(CAP_DAC_READ_SEARCH) | CAPBIT(CAP_FOWNER);

static const uint64_t kInnerCaps = CAPBIT(CAP_SYS_ADMIN) | CAPBIT(CAP_CHOWN) | CAPBIT(CAP_DAC_OVERRIDE) | CAPBIT(CAP_DAC_READ_SEARCH) | CAPBIT(CAP_FOWNER) | CAPBIT(CAP_FSETID) | CAPBIT(CAP_KILL) | CAPBIT(CAP_SETUID) | CAPBIT(CAP_SETGID) | CAPBIT(CAP_SETFCAP) | CAPBIT(CAP_SETPCAP) | CAPBIT(CAP_SYS_NICE) | CAPBIT(CAP_SYS_CHROOT) | CAPBIT(CAP_NET_ADMIN) | CAPBIT(CAP_NET_RAW) | CAPBIT(CAP_NET_BIND_SERVICE) | CAPBIT(CAP_NET_BROADCAST) | CAPBIT(CAP_IPC_LOCK) | CAPBIT(CAP_SYS_BOOT) | CAPBIT(CAP_SYS_TIME) | CAPBIT(CAP_SYS_TTY_CONFIG);

static const uint64_t kInnerCapsHi = CAPBIT2(CAP_WAKE_ALARM) | CAPBIT2(CAP_BLOCK_SUSPEND);

static const Target kTargets[] = {
    {"zygote", "u:r:hl_zygote:s0", "/data/local/hlbin/zygote_exec", kZygoteCapLo, kZygoteCapHi},
    {"servicemanager", "u:r:hl_servicemanager:s0", "/system/bin/servicemanager", NOCAPS, NOCAPS},
    {"hwservicemanager", "u:r:hl_hwservicemanager:s0", "/system/system_ext/bin/hwservicemanager", NOCAPS, NOCAPS},
    {"vold", "u:r:hl_vold:s0", "/system/bin/vold", kVoldCaps, NOCAPS},
    {"installd", "u:r:hl_installd:s0", "/system/bin/installd", kInstalldCaps, NOCAPS},
    {"surfaceflinger", "u:r:hl_surfaceflinger:s0", "/system/bin/surfaceflinger", CAPBIT(CAP_SYS_NICE), NOCAPS},
    {"bootanim", "u:r:hl_bootanim:s0", "/system/bin/bootanimation", NOCAPS, NOCAPS},
    {"wificond", "u:r:hl_wificond:s0", "/system/bin/wificond", CAPBIT(CAP_NET_ADMIN) | CAPBIT(CAP_NET_RAW), NOCAPS},
    {"idmap2d", "u:r:hl_idmap2d:s0", "/system/bin/idmap2d", NOCAPS, NOCAPS},
    {"artd", "u:r:hl_artd:s0", "/apex/com.android.art/bin/artd", kArtdCaps, NOCAPS},
    {"audioserver", "u:r:hl_audioserver:s0", "/system/bin/audioserver", NOCAPS, CAPBIT2(CAP_BLOCK_SUSPEND)},
    {"cameraserver", "u:r:hl_cameraserver:s0", "/system/bin/cameraserver", CAPBIT(CAP_SYS_NICE), NOCAPS},
    {"mediaserver", "u:r:hl_mediaserver:s0", "/system/bin/mediaserver64", NOCAPS, NOCAPS},
    {"sh", "u:r:hl_sh:s0", "/system/bin/sh", NOCAPS, NOCAPS},
    /* inner runs the guest init script in hl_launcher; it needs the caps the
     * script uses for mounts/chcon while remaining in the enforcing launcher domain. */
    {"inner", "u:r:hl_launcher:s0", "/system/bin/sh", kInnerCaps, kInnerCapsHi},
    {"heartbeat", "u:r:hl_heartbeat:s0", "/data/local/hlbin/hl_guest_heartbeat", NOCAPS, NOCAPS},
    {"log_sink", "u:r:hl_log_sink:s0", "/data/local/hlbin/hl_log_sink", NOCAPS, NOCAPS},
};

static const Target *find_target(const char *name) {
    for (size_t i = 0; i < sizeof(kTargets) / sizeof(kTargets[0]); i++) {
        if (strcmp(kTargets[i].name, name) == 0) return &kTargets[i];
    }
    return NULL;
}

static int read_small_file(const char *path, char *buf, size_t bufsz) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, bufsz - 1);
    int saved = errno;
    close(fd);
    if (n < 0) {
        errno = saved;
        return -1;
    }
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\0' || buf[n - 1] == '\r' ||
                     buf[n - 1] == ' ' || buf[n - 1] == '\t')) {
        buf[--n] = '\0';
    }
    return 0;
}

static int current_domain_is_launcher(void) {
    char dom[256];
    if (read_small_file("/proc/self/attr/current", dom, sizeof(dom)) != 0) {
        fprintf(stderr, "[hl_guest_enter] cannot read current SELinux domain: %s\n", strerror(errno));
        return -1;
    }
    if (strcmp(dom, LAUNCHER_DOMAIN) != 0) {
        fprintf(stderr, "[hl_guest_enter] wrong SELinux domain: %s (expected %s)\n", dom, LAUNCHER_DOMAIN);
        return -1;
    }
    return 0;
}

static int selinux_is_enforcing(void) {
    char val[16];
    if (read_small_file("/sys/fs/selinux/enforce", val, sizeof(val)) != 0) {
        fprintf(stderr, "[hl_guest_enter] cannot read SELinux enforce state: %s\n", strerror(errno));
        return -1;
    }
    if (strcmp(val, "1") != 0) {
        fprintf(stderr, "[hl_guest_enter] SELinux is not enforcing (enforce=%s)\n", val);
        return -1;
    }
    return 0;
}

static uint64_t mask_from_data(const struct __user_cap_data_struct data[2]) {
    return ((uint64_t)data[1].effective << 32) | data[0].effective;
}

static uint64_t permitted_from_data(const struct __user_cap_data_struct data[2]) {
    return ((uint64_t)data[1].permitted << 32) | data[0].permitted;
}

static int capget_data(const struct __user_cap_header_struct *hdr,
                       struct __user_cap_data_struct data[2]) {
    return (int)syscall(SYS_capget, hdr, data);
}

static int capset_data(const struct __user_cap_header_struct *hdr,
                       const struct __user_cap_data_struct data[2]) {
    return (int)syscall(SYS_capset, hdr, data);
}

static void fill_cap_data(struct __user_cap_data_struct data[2], uint64_t lo, uint64_t hi) {
    memset(data, 0, sizeof(struct __user_cap_data_struct) * 2);
    data[0].effective = (uint32_t)lo;
    data[0].permitted = (uint32_t)lo;
    data[1].effective = (uint32_t)hi;
    data[1].permitted = (uint32_t)hi;
}

static int get_cap_last_cap(void) {
    char buf[32];
    if (read_small_file("/proc/sys/kernel/cap_last_cap", buf, sizeof(buf)) == 0) {
        char *end = NULL;
        long v = strtol(buf, &end, 10);
        if (end != buf && *end == '\0' && v >= 0 && v <= 63) return (int)v;
    }
    return HL_CAP_LAST_CAP;
}

static int cap_in_mask(const Target *t, int cap) {
    if (cap < 0 || cap >= 64) return 0;
    if (cap < 32) return (t->cap_lo & CAPBIT((unsigned)cap)) != 0;
    return (t->cap_hi & CAPBIT2((unsigned)cap)) != 0;
}

static int cap_in_u64(uint64_t v, int cap) {
    return cap >= 0 && cap < 64 && ((v >> cap) & 1ULL) != 0;
}

static int drop_to_target_caps(const Target *t) {
    struct __user_cap_header_struct hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;

    struct __user_cap_data_struct old[2];
    if (capget_data(&hdr, old) != 0) {
        fprintf(stderr, "[hl_guest_enter] capget failed: %s\n", strerror(errno));
        return -1;
    }
    uint64_t old_permitted = permitted_from_data(old);
    uint64_t target = t->cap_lo | (t->cap_hi << 32);
    int last_cap = get_cap_last_cap();
    for (int cap = 0; cap <= last_cap; cap++) {
        if (cap_in_mask(t, cap) && !cap_in_u64(old_permitted, cap)) {
            fprintf(stderr, "[hl_guest_enter] required capability %d unavailable for %s\n", cap, t->name);
            return -1;
        }
    }
    if (!cap_in_u64(old_permitted, CAP_SETPCAP)) {
        fprintf(stderr, "[hl_guest_enter] CAP_SETPCAP unavailable; cannot reduce bounding set\n");
        return -1;
    }

    uint64_t work = target | CAPBIT(CAP_SETPCAP);
    struct __user_cap_data_struct data[2];
    fill_cap_data(data, (uint32_t)work, (uint32_t)(work >> 32));
    if (capset_data(&hdr, data) != 0) {
        fprintf(stderr, "[hl_guest_enter] preliminary capset failed: %s\n", strerror(errno));
        return -1;
    }

    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0) {
        fprintf(stderr, "[hl_guest_enter] ambient capability clear failed: %s\n", strerror(errno));
        return -1;
    }

    for (int cap = 0; cap <= last_cap; cap++) {
        if (cap_in_mask(t, cap)) continue;
        int in_bounding = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (in_bounding < 0) {
            if (errno == EINVAL) continue;
            fprintf(stderr, "[hl_guest_enter] PR_CAPBSET_READ(%d) failed: %s\n", cap, strerror(errno));
            return -1;
        }
        if (in_bounding == 0) continue;
        if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) != 0) {
            fprintf(stderr, "[hl_guest_enter] PR_CAPBSET_DROP(%d) failed: %s\n", cap, strerror(errno));
            return -1;
        }
    }

    fill_cap_data(data, t->cap_lo, t->cap_hi);
    if (capset_data(&hdr, data) != 0) {
        fprintf(stderr, "[hl_guest_enter] final capset failed: %s\n", strerror(errno));
        return -1;
    }

    struct __user_cap_data_struct verify[2];
    if (capget_data(&hdr, verify) != 0) {
        fprintf(stderr, "[hl_guest_enter] final capget failed: %s\n", strerror(errno));
        return -1;
    }
    if (mask_from_data(verify) != target || permitted_from_data(verify) != target ||
        verify[0].inheritable != 0 || verify[1].inheritable != 0) {
        fprintf(stderr, "[hl_guest_enter] capability verification failed for %s\n", t->name);
        return -1;
    }
    for (int cap = 0; cap <= last_cap; cap++) {
        int in_bounding = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (in_bounding < 0) {
            if (errno == EINVAL) continue;
            fprintf(stderr, "[hl_guest_enter] bounding read(%d) failed: %s\n", cap, strerror(errno));
            return -1;
        }
        if ((in_bounding != 0) != (cap_in_mask(t, cap) != 0)) {
            fprintf(stderr, "[hl_guest_enter] bounding set mismatch at capability %d\n", cap);
            return -1;
        }
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        fprintf(stderr, "[hl_guest_enter] PR_SET_NO_NEW_PRIVS failed: %s\n", strerror(errno));
        return -1;
    }
    return 0;
}

static int write_all(int fd, const char *buf, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, buf, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        buf += n;
        len -= (size_t)n;
    }
    return 0;
}

static int set_domain_readback(const char *domain) {
    size_t n = strlen(domain) + 1;
    int fd = open("/proc/self/attr/current", O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "[hl_guest_enter] open attr/current for write failed: %s\n", strerror(errno));
        return -1;
    }
    int rc = write_all(fd, domain, n);
    int saved = errno;
    close(fd);
    if (rc != 0) {
        fprintf(stderr, "[hl_guest_enter] setcon to %s failed: %s\n", domain, strerror(saved));
        return -1;
    }

    char actual[256];
    if (read_small_file("/proc/self/attr/current", actual, sizeof(actual)) != 0) {
        fprintf(stderr, "[hl_guest_enter] cannot read back SELinux domain: %s\n", strerror(errno));
        return -1;
    }
    if (strcmp(actual, domain) != 0) {
        fprintf(stderr, "[hl_guest_enter] domain readback mismatch: got %s expected %s\n", actual, domain);
        return -1;
    }
    return 0;
}

static void verify_program(const char *program) {
    struct stat st;
    if (access(program, X_OK) != 0) {
        fprintf(stderr, "[hl_guest_enter] program not executable: %s (%s)\n", program, strerror(errno));
        exit(1);
    }
    if (stat(program, &st) != 0) {
        fprintf(stderr, "[hl_guest_enter] stat program failed: %s (%s)\n", program, strerror(errno));
        exit(1);
    }
    if (!S_ISREG(st.st_mode) || st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        fprintf(stderr, "[hl_guest_enter] program is not a root-owned non-writable regular file: %s\n", program);
        exit(1);
    }
}

static void close_extra_fds(void) {
#ifdef __NR_close_range
    if (syscall(__NR_close_range, 3U, ~0U, 0U) == 0) return;
#endif
    long maxfd = sysconf(_SC_OPEN_MAX);
    if (maxfd < 0 || maxfd > 65536) maxfd = 65536;
    for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
}

static int do_verify(void) {
    if (geteuid() != 0) {
        fprintf(stderr, "[hl_guest_enter] verify requires euid 0\n");
        return 1;
    }
    if (current_domain_is_launcher() != 0) return 1;
    if (selinux_is_enforcing() != 0) return 1;
    return 0;
}

static int do_enter(const Target *t, char *const program_argv[]) {
    if (strcmp(program_argv[0], t->program) != 0) {
        fprintf(stderr, "[hl_guest_enter] program mismatch for %s: %s (expected %s)\n",
                t->name, program_argv[0], t->program);
        return 1;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "[hl_guest_enter] launch requires euid 0\n");
        return 1;
    }
    if (current_domain_is_launcher() != 0) return 1;
    if (selinux_is_enforcing() != 0) return 1;
    verify_program(t->program);
    if (drop_to_target_caps(t) != 0) return 1;
    if (set_domain_readback(t->domain) != 0) return 1;
    close_extra_fds();
    execve(t->program, program_argv, environ);
    fprintf(stderr, "[hl_guest_enter] execve %s failed: %s\n", t->program, strerror(errno));
    return 127;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--verify") == 0) return do_verify();
    if (argc < 3 || argv[1][0] == '-') {
        fprintf(stderr, "usage: hl_guest_enter --verify\n"
                        "       hl_guest_enter <target> <program> [args...]\n");
        return 2;
    }
    const Target *t = find_target(argv[1]);
    if (!t) {
        fprintf(stderr, "[hl_guest_enter] unknown target: %s\n", argv[1]);
        return 2;
    }
    return do_enter(t, &argv[2]);
}
