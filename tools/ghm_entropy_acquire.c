/*
 * ghm_entropy_acquire — bounded nonblocking acquisition of kernel-credited
 * entropy bytes from /dev/random.
 *
 * Usage: ghm_entropy_acquire [--hex] [--raw] [--bytes N] [--timeout-ms N]
 *
 * Opens /dev/random O_RDONLY|O_NONBLOCK|O_CLOEXEC, reads exactly N bytes with
 * a bounded retry loop that handles:
 *   - short reads (Linux 3.14 returns only kernel-credited bits available);
 *   - EINTR (interrupted by signal, retry immediately, bounded by deadline);
 *   - EAGAIN (pool exhausted, poll with backoff then retry, bounded by deadline).
 *
 * No /dev/urandom fallback. No reduced-strength path. Returns 1 on any
 * failure (device unreachable, timeout, unexpected error).
 *
 * Default: 16 bytes, hex output, 2000 ms timeout, /dev/random (hardcoded).
 *
 * Why this exists: device_identity.sh on Linux 3.14 cannot use dd(1) to read
 * /dev/random reliably — dd reports a short read when the kernel has fewer
 * credited bits than bs, and the identity script's test-then-generate pattern
 * consumed the pool before the actual draw. This helper does the bounded
 * acquisition in one pass, so the caller gets exactly the bytes it asked for
 * or a clean failure.
 *
 * Security: runs as the manager uid (ghmmanager, 423). Opens only /dev/random
 * (hardcoded, not operator-overridable in production). No fallback to a weaker
 * source. The output is exactly the kernel-credited bytes, nothing synthesized.
 *
 * Portability: uses int64_t for monotonic milliseconds to avoid 32-bit overflow
 * on MIPS32 (long is 32-bit there, wraps at ~24.8 days). Deadline is checked
 * across all retry paths (EINTR, EAGAIN, short reads) to prevent unbounded
 * spinning under signal storms or pool starvation.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* Hardcoded device path. Not operator-overridable in production: the manager
 * uid must read from the kernel's entropy source, not a test fixture. The
 * native test suite (tools/test-ghm-entropy-acquire.sh) compiles a separate
 * test binary with --device support; the production binary in the image does
 * not expose that flag. */
static const char *const DEVICE_PATH = "/dev/random";

/* Monotonic clock in milliseconds as int64_t. On MIPS32, long is 32-bit and
 * wraps at ~24.8 days; int64_t (long long) is 64-bit and does not wrap within
 * any reasonable uptime. Returns -1 on clock failure. */
static int64_t monotonic_ms(void)
{
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return -1;
	return (int64_t)ts.tv_sec * 1000LL + (int64_t)ts.tv_nsec / 1000000LL;
}

/* Acquire exactly `need` bytes from fd into buf, bounded by timeout_ms.
 *
 * Returns 0 on success (got == need), -1 on any failure. *got_out always
 * reflects the number of bytes accumulated (for non-secret progress logging).
 *
 * The loop handles the three Linux 3.14 /dev/random read outcomes:
 *   n > 0:   short read, kernel returned fewer bytes than requested because
 *            only that many credited bits were available. Accumulate and
 *            continue reading the remainder.
 *   n == 0:  EOF. /dev/random never returns EOF on a real system; treat as
 *            a broken device.
 *   n < 0:   EINTR  — interrupted by signal, check deadline and retry.
 *            EAGAIN — no credited bits available right now, poll(2) with
 *                     exponential backoff (50ms, 100ms, 200ms, cap 200ms),
 *                     bounded by the deadline.
 *            other  — unexpected error, fail closed.
 *
 * Deadline is checked on every iteration (including after EINTR) to prevent
 * unbounded spinning under signal storms or pool starvation by another reader.
 */
static int acquire(int fd, uint8_t *buf, size_t need, int64_t timeout_ms,
	size_t *got_out)
{
	int64_t start, deadline;
	size_t got = 0;
	int poll_ms = 50; /* initial poll interval, doubles up to 200ms */

	*got_out = 0;
	if (timeout_ms <= 0)
		timeout_ms = 2000;

	start = monotonic_ms();
	if (start < 0)
		return -1; /* clock failed before we even started */
	deadline = start + timeout_ms;

	while (got < need) {
		/* Check deadline before each read attempt. This catches the case
		 * where we've been spinning on EINTR or EAGAIN and the timeout
		 * has elapsed. */
		int64_t now = monotonic_ms();
		if (now < 0 || now >= deadline)
			return -1;

		ssize_t n = read(fd, buf + got, need - got);
		if (n > 0) {
			got += (size_t)n;
			*got_out = got;
			/* Reset backoff on successful read */
			poll_ms = 50;
			continue;
		}
		if (n == 0)
			return -1; /* EOF: not a real random device */

		/* n < 0: check errno */
		if (errno == EINTR) {
			/* Signal interrupted. Check deadline and retry. The
			 * deadline check at the top of the loop will catch
			 * timeout expiry. */
			continue;
		}

		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			/* No credited bits available. Poll with backoff. On
			 * Linux 3.14, if another reader drained the pool
			 * between our precheck and this read, we need to wait
			 * for the kernel to credit more bits. Exponential
			 * backoff (50ms, 100ms, 200ms, cap 200ms) prevents
			 * busy-looping while staying responsive. */
			now = monotonic_ms();
			if (now < 0 || now >= deadline)
				return -1;
			int64_t remaining = deadline - now;
			int this_poll = (remaining < poll_ms) ? (int)remaining : poll_ms;
			struct pollfd pfd;
			pfd.fd = fd;
			pfd.events = POLLIN;
			pfd.revents = 0;
			int pr = poll(&pfd, 1, this_poll);
			if (pr < 0) {
				if (errno == EINTR)
					continue; /* signal during poll, check deadline and retry */
				return -1;
			}
			/* pr == 0: poll timed out, loop back to read which
			 * will get EAGAIN again and re-poll with increased
			 * backoff. pr > 0: data may be available, loop back
			 * to read. */
			if (pr == 0) {
				/* Increase backoff, cap at 200ms */
				poll_ms = (poll_ms < 200) ? (poll_ms * 2) : 200;
			}
			continue;
		}

		/* Any other errno: fail closed. */
		return -1;
	}
	return 0;
}

/* Strict argument parsing. No operator-overridable device path in production.
 * Returns 0 on success, 1 on parse error (with usage message to stderr). */
static int parse_args(int argc, char **argv, size_t *need, int *raw, int64_t *timeout_ms)
{
	int i;
	*need = 16;
	*raw = 0;
	*timeout_ms = 2000;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--hex") == 0) {
			*raw = 0;
		} else if (strcmp(argv[i], "--raw") == 0) {
			*raw = 1;
		} else if (strcmp(argv[i], "--bytes") == 0) {
			if (i + 1 >= argc) {
				fprintf(stderr, "ghm_entropy_acquire: --bytes requires an argument\n");
				return 1;
			}
			i++;
			char *endp;
			long v = strtol(argv[i], &endp, 10);
			if (*endp != '\0' || v <= 0 || v > 256) {
				fprintf(stderr, "ghm_entropy_acquire: --bytes must be 1..256\n");
				return 1;
			}
			*need = (size_t)v;
		} else if (strcmp(argv[i], "--timeout-ms") == 0) {
			if (i + 1 >= argc) {
				fprintf(stderr, "ghm_entropy_acquire: --timeout-ms requires an argument\n");
				return 1;
			}
			i++;
			char *endp;
			long v = strtol(argv[i], &endp, 10);
			if (*endp != '\0' || v <= 0 || v > 60000) {
				fprintf(stderr, "ghm_entropy_acquire: --timeout-ms must be 1..60000\n");
				return 1;
			}
			*timeout_ms = (int64_t)v;
		} else {
			fprintf(stderr,
				"usage: ghm_entropy_acquire [--hex|--raw] [--bytes N] [--timeout-ms N]\n");
			return 1;
		}
	}
	return 0;
}

int main(int argc, char **argv)
{
	size_t need;
	int raw;
	int64_t timeout_ms;

	if (parse_args(argc, argv, &need, &raw, &timeout_ms) != 0)
		return 1;

	int fd = open(DEVICE_PATH, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) {
		/* Deliberately not perror: the manager startup wrapper logs
		 * stderr, and the device path is hardcoded so the error is
		 * always the same. */
		fprintf(stderr, "ghm_entropy_acquire: open failed\n");
		return 1;
	}

	uint8_t buf[256];
	size_t got = 0;
	int64_t t0 = monotonic_ms();
	int rc = acquire(fd, buf, need, timeout_ms, &got);
	int64_t elapsed = (t0 < 0) ? -1 : monotonic_ms() - t0;
	if (rc != 0) {
		close(fd);
		/* Non-secret progress: counts and timing only, never the bytes.
		 * Lets the caller log the cold-boot acquisition rate. */
		fprintf(stderr, "ghm_entropy_acquire: acquisition failed: %zu/%zu bytes in %lld ms\n",
			got, need, (long long)elapsed);
		return 1;
	}
	close(fd);
	fprintf(stderr, "ghm_entropy_acquire: acquired %zu bytes in %lld ms\n",
		need, (long long)elapsed);

	if (raw) {
		if (fwrite(buf, 1, need, stdout) != need)
			return 1;
	} else {
		size_t i;
		for (i = 0; i < need; i++)
			printf("%02x", buf[i]);
		printf("\n");
	}

	/* Zeroize the stack buffer before returning. The bytes are already
	 * written to stdout, but the local copy should not outlive the call. */
	memset(buf, 0, sizeof(buf));
	return 0;
}
