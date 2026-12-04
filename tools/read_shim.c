/*
 * read_shim.c — LD_PRELOAD shim for testing ghm_entropy_acquire.
 *
 * Overrides read() to inject controlled outcomes: short reads, EINTR, EAGAIN,
 * EOF, and delays. The behavior is controlled by environment variables:
 *
 *   GHM_SHIM_SCENARIO=name   Select a predefined scenario (see below)
 *   GHM_SHIM_TRACE=path      Append a trace line for each read() call
 *
 * Scenarios:
 *   short-then-full   First read returns 4 bytes, second returns the rest
 *   eintr-then-full   First read returns EINTR, second returns all bytes
 *   eagain-then-full  First read returns EAGAIN, second returns all bytes
 *   partial-progress  Three reads: 4, 4, 8 bytes (total 16)
 *   timeout           All reads return EAGAIN (helper should time out)
 *   eof               First read returns 0 (EOF)
 *   eintr-loop        All reads return EINTR (helper should time out)
 *
 * The shim only intercepts reads on the fd that was opened for /dev/random
 * (detected by the path). Other reads pass through to the real read().
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Real read() function */
static ssize_t (*real_read)(int fd, void *buf, size_t count) = NULL;

/* Track which fd is the entropy device */
static int entropy_fd = -1;
static int read_count = 0;

/* Trace file */
static FILE *trace_file = NULL;

/* Scenario state */
static const char *scenario = NULL;

static void init(void) __attribute__((constructor));
static void init(void)
{
	real_read = dlsym(RTLD_NEXT, "read");
	scenario = getenv("GHM_SHIM_SCENARIO");
	const char *trace_path = getenv("GHM_SHIM_TRACE");
	if (trace_path && trace_path[0]) {
		trace_file = fopen(trace_path, "a");
	}
}

static void cleanup(void) __attribute__((destructor));
static void cleanup(void)
{
	if (trace_file) {
		fclose(trace_file);
		trace_file = NULL;
	}
}

/* Intercept open() to detect when /dev/random is opened */
int open(const char *pathname, int flags, ...);
int open(const char *pathname, int flags, ...)
{
	int (*real_open)(const char *, int, ...);
	real_open = dlsym(RTLD_NEXT, "open");

	/* Handle both 2-arg and 3-arg forms */
	mode_t mode = 0;
	if (flags & O_CREAT) {
		va_list ap;
		va_start(ap, flags);
		mode = va_arg(ap, mode_t);
		va_end(ap);
	}

	int fd;
	if (flags & O_CREAT) {
		fd = real_open(pathname, flags, mode);
	} else {
		fd = real_open(pathname, flags);
	}

	/* Track the entropy device fd */
	if (fd >= 0 && pathname && strstr(pathname, "random") != NULL) {
		entropy_fd = fd;
		read_count = 0;
		if (trace_file) {
			fprintf(trace_file, "open: %s -> fd %d\n", pathname, fd);
			fflush(trace_file);
		}
	}

	return fd;
}

/* Intercept read() to inject controlled outcomes */
ssize_t read(int fd, void *buf, size_t count);
ssize_t read(int fd, void *buf, size_t count)
{
	if (!real_read) {
		real_read = dlsym(RTLD_NEXT, "read");
	}

	/* Only intercept reads on the entropy device */
	if (fd != entropy_fd || !scenario) {
		return real_read(fd, buf, count);
	}

	read_count++;
	if (trace_file) {
		fprintf(trace_file, "read #%d: fd %d, count %zu\n", read_count, fd, count);
		fflush(trace_file);
	}

	/* Scenario: short-then-full */
	if (strcmp(scenario, "short-then-full") == 0) {
		if (read_count == 1) {
			/* First read: return 4 bytes */
			memset(buf, 0xAA, 4);
			if (trace_file) {
				fprintf(trace_file, "  -> short read: 4 bytes\n");
				fflush(trace_file);
			}
			return 4;
		}
		/* Subsequent reads: return the rest */
		size_t need = count;
		memset(buf, 0xBB, need);
		if (trace_file) {
			fprintf(trace_file, "  -> full read: %zu bytes\n", need);
			fflush(trace_file);
		}
		return need;
	}

	/* Scenario: eintr-then-full */
	if (strcmp(scenario, "eintr-then-full") == 0) {
		if (read_count == 1) {
			/* First read: return EINTR */
			errno = EINTR;
			if (trace_file) {
				fprintf(trace_file, "  -> EINTR\n");
				fflush(trace_file);
			}
			return -1;
		}
		/* Subsequent reads: return all bytes */
		memset(buf, 0xCC, count);
		if (trace_file) {
			fprintf(trace_file, "  -> full read: %zu bytes\n", count);
			fflush(trace_file);
		}
		return count;
	}

	/* Scenario: eagain-then-full */
	if (strcmp(scenario, "eagain-then-full") == 0) {
		if (read_count == 1) {
			/* First read: return EAGAIN */
			errno = EAGAIN;
			if (trace_file) {
				fprintf(trace_file, "  -> EAGAIN\n");
				fflush(trace_file);
			}
			return -1;
		}
		/* Subsequent reads: return all bytes */
		memset(buf, 0xDD, count);
		if (trace_file) {
			fprintf(trace_file, "  -> full read: %zu bytes\n", count);
			fflush(trace_file);
		}
		return count;
	}

	/* Scenario: partial-progress */
	if (strcmp(scenario, "partial-progress") == 0) {
		if (read_count == 1) {
			memset(buf, 0x11, 4);
			if (trace_file) {
				fprintf(trace_file, "  -> partial: 4 bytes\n");
				fflush(trace_file);
			}
			return 4;
		}
		if (read_count == 2) {
			memset(buf, 0x22, 4);
			if (trace_file) {
				fprintf(trace_file, "  -> partial: 4 bytes\n");
				fflush(trace_file);
			}
			return 4;
		}
		if (read_count == 3) {
			memset(buf, 0x33, 8);
			if (trace_file) {
				fprintf(trace_file, "  -> final: 8 bytes\n");
				fflush(trace_file);
			}
			return 8;
		}
		/* Should not reach here */
		return real_read(fd, buf, count);
	}

	/* Scenario: timeout (all reads return EAGAIN) */
	if (strcmp(scenario, "timeout") == 0) {
		errno = EAGAIN;
		if (trace_file) {
			fprintf(trace_file, "  -> EAGAIN (timeout scenario)\n");
			fflush(trace_file);
		}
		return -1;
	}

	/* Scenario: eof */
	if (strcmp(scenario, "eof") == 0) {
		if (trace_file) {
			fprintf(trace_file, "  -> EOF\n");
			fflush(trace_file);
		}
		return 0;
	}

	/* Scenario: eintr-loop (all reads return EINTR) */
	if (strcmp(scenario, "eintr-loop") == 0) {
		errno = EINTR;
		if (trace_file) {
			fprintf(trace_file, "  -> EINTR (loop scenario)\n");
			fflush(trace_file);
		}
		return -1;
	}

	/* Unknown scenario: pass through */
	return real_read(fd, buf, count);
}
