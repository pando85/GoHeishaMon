/* Descriptor and ownership checks for manager-to-root file handoffs. */
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct ghm_fd_meta {
    uint32_t mode, links, owner;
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
    *meta = (struct ghm_fd_meta){s.mode, s.links, s.owner};
#else
    struct stat s;
    if (fstat(fd, &s) != 0) return -1;
    *meta = (struct ghm_fd_meta){s.st_mode, s.st_nlink, s.st_uid};
#endif
    return 0;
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
