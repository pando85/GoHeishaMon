#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Use libc's target ABI and legacy-kernel fallback. Zig's C translator
 * makes MIPS musl struct stat opaque. */
int ghm_same_file(const char *a, const char *b)
{
    struct stat one, two;
    return stat(a, &one) == 0 && stat(b, &two) == 0 &&
           one.st_dev == two.st_dev && one.st_ino == two.st_ino;
}

/* Read dir/name only if both are this process's own and nobody else can
 * change them: the directory reached without a symlink, owned by euid and not
 * group- or world-writable; the file regular, single-link, owned by euid,
 * exactly 0600, smaller than cap. Returns the byte count, or -1 for absent,
 * unsafe or unreadable. Used for the root SSH key request, which the manager
 * (another uid) must not be able to plant or alter. */
int ghm_read_private(const char *dir, const char *name, char *buf, int cap)
{
    struct stat st;
    uid_t me = geteuid();
    int n = -1, len = 0;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0)
        return -1;
    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != me ||
        (st.st_mode & 022) != 0) {
        close(dfd);
        return -1;
    }
    int fd = openat(dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(dfd);
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == me &&
        st.st_nlink == 1 && (st.st_mode & 07777) == 0600 && st.st_size < cap) {
        for (;;) {
            ssize_t r = read(fd, buf + len, (size_t)(cap - len));
            if (r == 0) {
                n = len;
                break;
            }
            if (r < 0)
                break;
            len += (int)r;
            if (len >= cap)
                break; /* grew while reading: refuse */
        }
    }
    close(fd);
    return n;
}

/* CLOCK_MONOTONIC in milliseconds: the clock the manager's sshkey verbs use,
 * so a press time recorded here is comparable with the request's window. */
long long ghm_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return -1;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
