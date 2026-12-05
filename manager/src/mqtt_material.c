/* Descriptor and ownership checks for the manager's file handoffs: root-to-manager
 * and manager-to-root, plus the state tree the unprivileged importer must own. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

struct ghm_fd_meta {
    uint32_t mode, links, owner, group;
    uint64_t dev, ino;
};

static int fd_meta(int fd, struct ghm_fd_meta *meta) {
#if defined(__mips__) && _MIPS_SIM == _ABIO32
    /* Linux MIPS O32 asm/stat.h, fstat64 (not musl's time64 fstat),
     * already available on 3.14. Keep padding through st_blocks. */
    struct {
        uint32_t dev, pad0[3];
        uint64_t ino;
        uint32_t mode, links, owner, gid, rdev, pad1[3];
        int64_t size;
        uint32_t times[6], blksize, pad2;
        int64_t blocks;
    } s;
    _Static_assert(__builtin_offsetof(__typeof__(s), mode) == 24, "MIPS mode offset");
    _Static_assert(__builtin_offsetof(__typeof__(s), owner) == 32, "MIPS UID offset");
    if (syscall(SYS_fstat64, fd, &s) != 0) return -1;
    *meta = (struct ghm_fd_meta){s.mode, s.links, s.owner, s.gid, s.dev, s.ino};
#else
    struct stat s;
    if (fstat(fd, &s) != 0) return -1;
    *meta = (struct ghm_fd_meta){s.st_mode, s.st_nlink, s.st_uid, s.st_gid, s.st_dev, s.st_ino};
#endif
    return 0;
}

/* Compare the open objects, not their names or the /proc/PID/exe link text.
 * Keeping both descriptors open pins both inodes across concurrent renames. */
int ghm_fd_is_regular(int fd) {
    struct ghm_fd_meta meta;
    if (fd_meta(fd, &meta)) return 0;
    return S_ISREG(meta.mode) ? 1 : 0;
}

int ghm_same_regular_file(int a, int b) {
    struct ghm_fd_meta first, second;
    if (fd_meta(a, &first) || fd_meta(b, &second)) return 0;
    return S_ISREG(first.mode) && S_ISREG(second.mode) &&
        first.dev == second.dev && first.ino == second.ino;
}

/* Shared by MQTT upload and the signed update handoff. The basename is
 * always a fixed internal name, never a request-supplied path. */
int ghm_open_private_input(const char *dir, const char *name, uid_t owner) {
    struct ghm_fd_meta s;
    int d = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (d < 0) return -1;
    if (fd_meta(d, &s) || s.owner != owner || (s.mode & 0777) != 0700) {
        close(d);
        return -1;
    }
    int f = openat(d, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(d);
    if (f < 0) return -1;
    if (fd_meta(f, &s) || !S_ISREG(s.mode) || s.owner != owner ||
        s.links != 1 || (s.mode & 0777) != 0600) {
        close(f);
        return -1;
    }
    return f;
}

int ghm_progress_directory_ok(int fd, gid_t group) {
    struct ghm_fd_meta meta;
    struct statfs fs;
    if (fd_meta(fd, &meta)) return 0;
    if (meta.owner != 0 || !S_ISDIR(meta.mode) || (meta.mode & 07777) != 0750 || meta.group != group) return 0;
    if (fstatfs(fd, &fs) != 0) return 0;
    return (unsigned long)fs.f_type == 0x01021994UL || (unsigned long)fs.f_type == 0x858458f6UL;
}

/* The ownership question the console verbs ask: the directory must be absent (the caller
 * will create it as its own) or be a real directory, reached without following a symlink,
 * owned by `owner`. The mode is deliberately not part of this question: what has to be true
 * for every verb that writes owner material is that the account which will read those
 * records back owns the tree, and the host suites build their own scratch state directories
 * at the umask of whoever runs them. A tree owned by somebody else is a refusal, because
 * writing into it produces exactly the device R02 describes: it accepts a password, and
 * then the service ignores it because it cannot read the verifier. */
int ghm_directory_owned_by(const char *path, uid_t owner) {
    struct ghm_fd_meta s;
    int d = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (d < 0) return errno == ENOENT ? 1 : 0;
    int ok = !fd_meta(d, &s) && S_ISDIR(s.mode) && s.owner == owner;
    close(d);
    return ok ? 1 : 0;
}

/* The privilege invariant an unprivileged import runs under (R02): the directory is a
 * real directory, not a symlink, owned by `owner` at exactly 0700.
 *
 * This is the question the manager has to answer about its own state tree before it
 * destroys a credential, and it is the one question a path string cannot answer: a tree
 * that became root-owned (an image with no service account, or an earlier root-run
 * import) makes every write here succeed while leaving the running service unable to
 * read what it wrote. `open(O_NOFOLLOW)` plus fstat is what proves it, on both shipped
 * ABIs, without a path-based stat that a rename could move under the check.
 *
 * A directory that is not there yet is not a mismatch: the caller is the one that
 * creates it (0700, its own uid), which is exactly the first-boot case this path has
 * to work for. Anything the caller cannot open at all — a symlink, a file, a tree it
 * has no business reading — fails the check. */
int ghm_state_directory_ok(const char *path, uid_t owner) {
    struct ghm_fd_meta s;
    int d = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (d < 0) return errno == ENOENT ? 1 : 0;
    int ok = !fd_meta(d, &s) && S_ISDIR(s.mode) && s.owner == owner && (s.mode & 0777) == 0700;
    close(d);
    return ok ? 1 : 0;
}

/* A report the root side wrote for the manager to read, on a fixed name, under a
 * world-writable directory. Provenance is the only thing that makes it evidence:
 * owner 0 says the device's own script wrote it (nothing else can create a uid-0
 * file), group and mode say only the manager can read the passphrase inside it,
 * and nlink 1 says it is not a link to something else that happens to be readable.
 * Without all three, "the live configuration" is just a file anyone planted, and
 * the manager would adopt it as the state to roll back to. */
int ghm_root_report_ok(int fd, uid_t owner, gid_t group, unsigned mode) {
    struct ghm_fd_meta s;
    if (fd_meta(fd, &s)) return 0;
    if (!S_ISREG(s.mode)) return 0;
    if (s.owner != owner || s.group != group) return 0;
    if ((s.mode & 0777) != mode) return 0;
    if (s.links != 1) return 0;
    return 1;
}

/* The updater holds its transaction lock for the socket's entire lifetime.
 * A checked factory-created, non-writable parent is required. */
int ghm_open_progress_socket(int dir, gid_t collector_group) {
    const char name[] = "progress.sock";
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    int length = snprintf(addr.sun_path, sizeof(addr.sun_path), "/proc/self/fd/%d/%s", dir, name);
    if (length < 0 || (size_t)length >= sizeof(addr.sun_path)) return -1;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    int on = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) != 0) goto fail;
    if (unlinkat(dir, name, 0) != 0 && errno != ENOENT) goto fail;
    if (bind(fd, (struct sockaddr *)&addr, offsetof(struct sockaddr_un, sun_path) + (size_t)length + 1) != 0)
        goto fail;
    if (fchownat(dir, name, 0, collector_group, 0) != 0 || fchmodat(dir, name, 0620, 0) != 0) {
        unlinkat(dir, name, 0);
        goto fail;
    }
    return fd;
fail:
    close(fd);
    return -1;
}

/* -2 means no usable packet yet. Never leave a received ancillary fd open,
 * even on truncated/malformed packets. SCM_CREDENTIALS are kernel-checked. */
int ghm_read_progress_packet(int fd, void *data, size_t cap, uint32_t *pid, uint32_t *uid) {
    union {
        struct cmsghdr align;
        char bytes[CMSG_SPACE(sizeof(struct ucred)) + CMSG_SPACE(sizeof(int))];
    } control;
    struct iovec iov = {.iov_base = data, .iov_len = cap};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1,
                        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes)};
    ssize_t n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? -2 : -1;
    unsigned num = 0;
    int foreign = 0;
    struct ucred sender = {0};
    for (size_t off = 0; msg.msg_controllen - off >= sizeof(struct cmsghdr);) {
        struct cmsghdr *c = (struct cmsghdr *)(control.bytes + off);
        const size_t remaining = msg.msg_controllen - off;
        if (c->cmsg_len < CMSG_LEN(0) || c->cmsg_len > remaining) return -2;
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
            size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
            for (size_t i = 0; i < count; ++i) {
                int sent_fd;
                memcpy(&sent_fd, CMSG_DATA(c) + i * sizeof(int), sizeof(sent_fd));
                close(sent_fd);
            }
        }
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_CREDENTIALS &&
            c->cmsg_len == CMSG_LEN(sizeof(sender))) {
            memcpy(&sender, CMSG_DATA(c), sizeof(sender));
            ++num;
        } else foreign = 1;
        const size_t advance = CMSG_ALIGN(c->cmsg_len);
        if (advance > remaining) break;
        off += advance;
    }
    if (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC) || n == 0 || foreign || num != 1 || sender.pid <= 1)
        return -2;
    *pid = (uint32_t)sender.pid;
    *uid = sender.uid;
    return (int)n;
}

/* /var is an immutable symlink to /tmp on the factory image. A sticky
 * root-owned /tmp and a non-writable /tmp/run protect the root socket. */
int ghm_ubus_endpoint_ok(void) {
    struct ghm_fd_meta meta;
    int tmp = open("/tmp", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (tmp < 0) return 0;
    int ok = !fd_meta(tmp, &meta) && meta.owner == 0 &&
        (!(meta.mode & 0022) || (meta.mode & S_ISVTX));
    int run = ok ? openat(tmp, "run", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) : -1;
    close(tmp);
    if (run < 0) return 0;
    ok = !fd_meta(run, &meta) && meta.owner == 0 && !(meta.mode & 0022);
    int sock = ok ? openat(run, "ubus.sock", O_PATH | O_NOFOLLOW | O_CLOEXEC) : -1;
    close(run);
    if (sock < 0) return 0;
    ok = !fd_meta(sock, &meta) && S_ISSOCK(meta.mode) && meta.owner == 0 &&
        !(meta.mode & 0077) && (meta.mode & S_IWUSR);
    close(sock);
    return ok;
}

static int64_t ghm_mono_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Fixed binary and arguments; the caller checks the root-only socket. */
static int capture_supervisor(char *data, size_t cap, int manager) {
    int pipefd[2];
    const int64_t start = ghm_mono_ms();
    if (start < 0 || pipe2(pipefd, O_CLOEXEC | O_NONBLOCK) != 0) return -1;
    sigset_t all, previous;
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &previous);
    pid_t pid = fork();
    if (pid != 0) sigprocmask(SIG_SETMASK, &previous, NULL);
    if (pid == 0) {
        char *const argv[] = {"/bin/ubus", "-s", "/tmp/run/ubus.sock", "-t", "1", "call", "service", "list", manager ? "{\"name\":\"goheishamon-manager\"}" : "{\"name\":\"goheishamon\"}", NULL};
        char *const env[] = {NULL};
        close(pipefd[0]);
        sigprocmask(SIG_SETMASK, &previous, NULL);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(127);
        if (pipefd[1] != STDOUT_FILENO) close(pipefd[1]);
        execve(argv[0], argv, env);
        _exit(127);
    }
    close(pipefd[1]);
    int result = -1;
    if (pid > 0) {
        size_t used = 0;
        int eof = 0, reaped = 0, status = 0;
        for (;;) {
            int64_t now = ghm_mono_ms();
            if (now < start || now - start >= 1250 || used >= cap) break;
            if (!eof) {
                ssize_t n = read(pipefd[0], data + used, cap - used);
                if (n > 0) used += (size_t)n;
                else if (n == 0) eof = 1;
                else if (errno != EAGAIN && errno != EINTR) break;
            }
            if (!reaped) {
                pid_t got = waitpid(pid, &status, WNOHANG);
                if (got < 0 && errno != EINTR) {
                    // No child remains with this identity if it was already reaped.
                    if (errno == ECHILD) reaped = 1;
                    break;
                }
                reaped = got == pid;
            }
            if (eof && reaped) {
                if (WIFEXITED(status) && WEXITSTATUS(status) == 0) result = (int)used;
                break;
            }
            struct pollfd read_end = { .fd = pipefd[0], .events = POLLIN };
            poll(&read_end, eof ? 0 : 1, 10);
        }
        if (!reaped) {
            kill(pid, SIGKILL);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
        }
    }
    close(pipefd[0]);
    return result;
}

int ghm_capture_supervisor(char *data, size_t cap) {
    return capture_supervisor(data, cap, 0);
}

int ghm_capture_manager_supervisor(char *data, size_t cap) {
    return capture_supervisor(data, cap, 1);
}

/* Check all four real/effective/saved/fs credentials, not just effective UID.
 * The /proc PID directory is pinned by the caller. */
int ghm_process_credentials(int procdir, uint32_t uid, uint32_t gid) {
    char text[4096];
    int fd = openat(procdir, "status", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return 0;
    size_t n = 0;
    while (n < sizeof(text) - 1) {
        ssize_t got = read(fd, text + n, sizeof(text) - 1 - n);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { close(fd); return 0; }
        if (!got) break;
        n += (size_t)got;
    }
    close(fd);
    if (!n || n == sizeof(text) - 1) return 0;
    text[n] = 0;
    unsigned a,b,c,d;
    char *u = strstr(text, "\nUid:");
    char *g = strstr(text, "\nGid:");
    if (!u || !g) return 0;
    if (sscanf(u+5, "%u %u %u %u", &a,&b,&c,&d) != 4 ||
        a != uid || b != uid || c != uid || d != uid) return 0;
    if (sscanf(g+5, "%u %u %u %u", &a,&b,&c,&d) != 4 ||
        a != gid || b != gid || c != gid || d != gid) return 0;
    return 1;
}

/* The caller uses the returned descriptor for every transaction mutation. */
int ghm_open_update_directory(const char *path, uid_t owner, int private) {
    struct ghm_fd_meta s;
    int d = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (d < 0) return -1;
    if (fd_meta(d, &s) || s.owner != owner ||
        (private ? (s.mode & 07777) != 0700 : (s.mode & 0022) != 0)) {
        close(d);
        return -1;
    }
    return d;
}

int ghm_open_update_live(int dir, const char *name, uid_t owner) {
    struct ghm_fd_meta s;
    int f = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (f < 0) return -1;
    if (fd_meta(f, &s) || !S_ISREG(s.mode) || s.owner != owner ||
        s.links != 1 || (s.mode & 07777) != 0755) {
        close(f);
        return -1;
    }
    return f;
}

/* A manager fallback can be an exact link to the immutable factory image.
 * Pin the symlink inode and read its target through the descriptor. Never
 * follow an arbitrary target, even inside the root-owned live directory. */
int ghm_open_update_factory_link(int dir, const char *name, const char *factory, uid_t owner) {
    char target[512];
    struct ghm_fd_meta meta;
    if (factory[0] != '/') return -1;
    int link = openat(dir, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (link < 0) return -1;
    ssize_t n = -1;
    if (!fd_meta(link, &meta) && S_ISLNK(meta.mode) && meta.owner == owner && meta.links == 1)
        n = readlinkat(link, "", target, sizeof(target));
    close(link);
    size_t want = strlen(factory);
    if (n <= 0 || (size_t)n >= sizeof(target) || (size_t)n != want ||
        memcmp(target, factory, want) != 0) return -1;
    return ghm_open_update_live(AT_FDCWD, factory, owner);
}

int ghm_make_update_factory_link(int dir, const char *name, const char *factory, uid_t owner) {
    if (factory[0] != '/') return -1;
    int fd = ghm_open_update_live(AT_FDCWD, factory, owner);
    if (fd < 0) return -1;
    close(fd);
    return symlinkat(factory, dir, name);
}

/* Used only inside a checked, privileged directory. ENOENT is distinguishable
 * from unsafe type/permissions or an I/O failure: only ENOENT is factory state. */
int ghm_open_update_record(int dir, const char *name, uid_t owner) {
    struct ghm_fd_meta s;
    int f = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (f < 0) return -1;
    if (fd_meta(f, &s) || !S_ISREG(s.mode) || s.owner != owner ||
        s.links != 1 || (s.mode & 07777) != 0600) {
        close(f);
        return -2;
    }
    return f;
}
