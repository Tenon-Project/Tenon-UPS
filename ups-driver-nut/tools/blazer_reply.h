#include <time.h>

static ssize_t read_blazer_reply(char *buf, size_t capacity)
{
	struct timespec start, now;
	if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
		return -1;
	for (;;) {
		long remaining;
		ssize_t n;
		if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
			return -1;
		remaining = (SER_WAIT_SEC - (now.tv_sec - start.tv_sec)) * 1000000L
			- (now.tv_nsec - start.tv_nsec) / 1000L;
		if (remaining <= 0)
			return 0;
		n = ser_get_buf(upsfd, buf, capacity, remaining / 1000000L, remaining % 1000000L);
		if (n <= 0)
			return n;
		for (ssize_t i = 0; i < n; ++i)
			if (buf[i] != '\r' && buf[i] != '\n')
				return n;
	}
}
