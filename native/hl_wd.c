/*
 * hl_wd — fail-safe watchdog lease supervisor/feeder for the Honor guest switch.
 *
 * This does NOT disable or write kernel watchdog controls. It only:
 *   - feeds an operator-supplied command (normally the exact /dev/RT_Monitor feed
 *     operation used by host system_server) while a lease is active and the guest
 *     heartbeat is healthy;
 *   - recovers once (via an operator-supplied command) when the lease, guest
 *     heartbeat, feeder, or deadlines fail;
 *   - exits cleanly when the lease is revoked for a normal return.
 *
 * It is started by switch.sh before host zygote/system_server are stopped and is
 * stopped/revoked by return.sh. If it dies unexpectedly, the feeder dies with it;
 * the hardware watchdog remains armed and can reset to stock (the guest is not
 * auto-started, so that is a single clean reboot, not a loop).
 *
 * No /proc/hangdetect or /sys/kernel/hungtask writes are performed here.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

static const char *g_feed_cmd;
static const char *g_heartbeat_file;
static const char *g_lease_file;
static const char *g_failure_file;
static const char *g_status_file;
static const char *g_recover_cmd;

static int g_feed_interval_ms = 5000;
static int g_start_deadline_ms = 120000;
static int g_max_hb_age_ms = 30000;
static int g_feed_fail_retries = 3;
static int g_recover_timeout_ms = 60000;
static int g_dry_run = 0;
static int g_feed_once = 0;

static uint64_t g_start_ms;
static uint64_t g_last_feed_ms;
static int g_hb_seen;
static uint64_t g_first_hb_ms;
static int g_recovering;
static volatile sig_atomic_t g_stop;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static uint64_t real_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static void log_msg(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fprintf(stderr, "[hl_wd %llu] %s\n", (unsigned long long)now_ms(), buf);
    fflush(stderr);
}

static int file_exists(const char *path) {
    return path && access(path, F_OK) == 0;
}

/* Returns heartbeat age in ms from the helper's realtime timestamp, or -1. */
static int heartbeat_age_ms(void) {
    int fd = open(g_heartbeat_file, O_RDONLY);
    if (fd < 0) return -1;
    char buf[128];
    int n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    char *end = NULL;
    unsigned long long ts = strtoull(buf, &end, 10);
    if (end == buf) return -1;
    uint64_t now = real_now_ms();
    if (now < (uint64_t)ts) return 0; /* clock weirdness; treat as fresh */
    if ((uint64_t)ts > now) return 0;
    return (int)(now - (uint64_t)ts);
}

static int lease_active(void) {
    return file_exists(g_lease_file);
}

static const char *heartbeat_status(void) {
    int age = heartbeat_age_ms();
    if (age >= 0) {
        if (age > g_max_hb_age_ms) return "guest heartbeat stale";
        if (!g_hb_seen) {
            g_hb_seen = 1;
            g_first_hb_ms = now_ms();
        }
        return NULL;
    }
    if (!g_hb_seen && (now_ms() - g_start_ms) < (uint64_t)g_start_deadline_ms)
        return NULL; /* first heartbeat not up yet */
    return "guest heartbeat missing";
}

static int run_child_timeout(const char *cmd, int timeout_ms) {
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        setpgid(0, 0);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        const char *sh = access("/system/bin/sh", X_OK) == 0 ? "/system/bin/sh" : "/bin/sh";
        execl(sh, "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    /* Put the child in its own process group so a timeout can kill its descendants. */
    setpgid(pid, pid);
    uint64_t deadline = now_ms() + (uint64_t)timeout_ms;
    int status = 0;
    for (;;) {
        pid_t r = waitpid(pid, &status, WNOHANG);
        if (r == pid) return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (r < 0 && errno != EINTR) return -1;
        if ((int64_t)(now_ms() - deadline) >= 0) {
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
            return -1;
        }
        usleep(20000);
    }
}

static int feed_once(void) {
    if (g_dry_run) return 0;
    if (!g_feed_cmd || !*g_feed_cmd) {
        log_msg("FEED_CMD_MISSING refusing to feed");
        return -1;
    }
    return run_child_timeout(g_feed_cmd, 5000);
}

static void write_status(const char *state, const char *reason) {
    if (!g_status_file) return;
    char path[512];
    snprintf(path, sizeof(path), "%s.tmp", g_status_file);
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    char agebuf[64];
    int hb_age = heartbeat_age_ms();
    if (hb_age < 0) snprintf(agebuf, sizeof(agebuf), "missing");
    else snprintf(agebuf, sizeof(agebuf), "%d", hb_age);
    dprintf(fd, "state=%s reason=%s hb_age_ms=%s lease=%s feed_interval_ms=%d start_deadline_ms=%d\n",
            state, reason ? reason : "-", agebuf, lease_active() ? "yes" : "no",
            g_feed_interval_ms, g_start_deadline_ms);
    close(fd);
    rename(path, g_status_file);
}

static void recover(const char *reason) {
    if (g_recovering) return;
    g_recovering = 1;
    log_msg("RECOVER reason=%s", reason);
    write_status("RECOVER", reason);
    if (file_exists(g_failure_file)) {
        log_msg("failure marker already present; not recovering again");
        exit(1);
    }
    int fd = open(g_failure_file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
        dprintf(fd, "reason=%s time=%llu\n", reason, (unsigned long long)real_now_ms());
        close(fd);
    }
    if (g_recover_cmd && *g_recover_cmd) {
        int rc = run_child_timeout(g_recover_cmd, g_recover_timeout_ms);
        log_msg("recovery command rc=%d", rc);
    } else {
        log_msg("no recovery command configured; exiting for watchdog/stock fallback");
    }
    exit(1);
}

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void usage(void) {
    fprintf(stderr,
            "usage: hl_wd --feed-cmd CMD --heartbeat-file F --lease-file F "
            "[--failure-file F] [--status-file F] [--recover-cmd CMD]\n"
            "       [--feed-interval-ms MS] [--start-deadline-ms MS] "
            "[--max-heartbeat-age-ms MS] [--feed-fail-retries N] "
            "[--recover-timeout-ms MS] [--dry-run]\n");
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--feed-cmd") && i + 1 < argc) g_feed_cmd = argv[++i];
        else if (!strcmp(argv[i], "--heartbeat-file") && i + 1 < argc) g_heartbeat_file = argv[++i];
        else if (!strcmp(argv[i], "--lease-file") && i + 1 < argc) g_lease_file = argv[++i];
        else if (!strcmp(argv[i], "--failure-file") && i + 1 < argc) g_failure_file = argv[++i];
        else if (!strcmp(argv[i], "--status-file") && i + 1 < argc) g_status_file = argv[++i];
        else if (!strcmp(argv[i], "--recover-cmd") && i + 1 < argc) g_recover_cmd = argv[++i];
        else if (!strcmp(argv[i], "--feed-interval-ms") && i + 1 < argc) g_feed_interval_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--start-deadline-ms") && i + 1 < argc) g_start_deadline_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--max-heartbeat-age-ms") && i + 1 < argc) g_max_hb_age_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--feed-fail-retries") && i + 1 < argc) g_feed_fail_retries = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--recover-timeout-ms") && i + 1 < argc) g_recover_timeout_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--dry-run")) g_dry_run = 1;
        else if (!strcmp(argv[i], "--feed-once")) g_feed_once = 1;
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) { usage(); return 0; }
        else {
            fprintf(stderr, "hl_wd: unknown/incomplete argument: %s\n", argv[i]);
            usage();
            return 2;
        }
    }

    if (!g_feed_cmd || !*g_feed_cmd) {
        fprintf(stderr, "hl_wd: --feed-cmd is required\n");
        usage();
        return 2;
    }
    if (g_feed_once) {
        int rc = feed_once();
        log_msg("feed-once rc=%d dry_run=%d", rc, g_dry_run);
        return rc == 0 ? 0 : 1;
    }
    if (!g_heartbeat_file || !g_lease_file) {
        fprintf(stderr, "hl_wd: --heartbeat-file and --lease-file are required\n");
        usage();
        return 2;
    }
    if (g_feed_interval_ms < 500) g_feed_interval_ms = 500;
    if (g_start_deadline_ms < 1000) g_start_deadline_ms = 1000;
    if (g_max_hb_age_ms < 1000) g_max_hb_age_ms = 1000;
    if (g_feed_fail_retries < 1) g_feed_fail_retries = 1;
    if (g_recover_timeout_ms < 100) g_recover_timeout_ms = 100;

    g_start_ms = now_ms();
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGHUP, on_signal);

    if (!lease_active()) {
        fprintf(stderr, "hl_wd: lease file %s missing; refusing to start (fail closed)\n", g_lease_file);
        return 2;
    }
    if (file_exists(g_failure_file)) {
        fprintf(stderr, "hl_wd: failure marker %s exists; refusing to start (clear it for a new attempt)\n",
                g_failure_file);
        return 3;
    }

    log_msg("start lease=%s heartbeat=%s feed_cmd=%s dry_run=%d", g_lease_file, g_heartbeat_file,
            g_feed_cmd, g_dry_run);
    write_status("RUNNING", "started");

    int next_feed = 0;
    int last_log = 0;
    while (!g_stop) {
        uint64_t now = now_ms();

        if (!lease_active()) {
            log_msg("lease revoked; exiting cleanly (no recovery)");
            write_status("STOPPED", "lease revoked");
            return 0;
        }
        if (file_exists(g_failure_file)) {
            log_msg("failure marker appeared; exiting (recovery already handled)");
            return 1;
        }

        const char *reason = heartbeat_status();
        if (reason) recover(reason);

        if ((int64_t)(now - next_feed) >= 0) {
            int ok = 0;
            for (int attempt = 0; attempt < g_feed_fail_retries; attempt++) {
                if (feed_once() == 0) {
                    ok = 1;
                    log_msg("feed ok");
                    break;
                }
                log_msg("feed attempt %d/%d failed", attempt + 1, g_feed_fail_retries);
                usleep(200000);
            }
            if (!ok) recover("feed command failed");
            g_last_feed_ms = now;
            next_feed = now + g_feed_interval_ms;
        }

        if (now - last_log >= 5000) {
            last_log = now;
            int hb_age = heartbeat_age_ms();
            log_msg("alive hb_age_ms=%d lease=%s last_feed=%llu",
                    hb_age < 0 ? -1 : hb_age, lease_active() ? "yes" : "no",
                    (unsigned long long)g_last_feed_ms);
            write_status("RUNNING", hb_age < 0 ? "waiting-heartbeat" : "healthy");
        }

        usleep(100000);
    }

    log_msg("stop signal; exiting cleanly (no recovery)");
    write_status("STOPPED", "signal");
    return 0;
}