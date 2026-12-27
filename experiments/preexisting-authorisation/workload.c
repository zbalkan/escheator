/* Local fixture only; the original descriptor is opened before attachment. */
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

static int read_one(int fd)
{
    char byte;
    return pread(fd, &byte, 1, 0) == 1 ? 0 : -1;
}

static int fresh_read(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    int rc = read_one(fd);
    return close(fd) || rc;
}

int main(int argc, char **argv)
{
    if (argc != 4 || prctl(PR_SET_NAME, "esch-e04-cal", 0, 0, 0))
        return 2;
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0)
        return 3;
    puts("E04_PREOPENED");
    if (fflush(stdout))
        return 4;
    struct timespec delay = {0, 50000000};
    unsigned i;
    for (i = 0; i < 1200 && access(argv[3], F_OK); ++i) {
        if (fresh_read(argv[2]))
            return 5;
        nanosleep(&delay, NULL);
    }
    if (i == 1200 || prctl(PR_SET_NAME, "esch-e04-old", 0, 0, 0))
        return 6;
    for (i = 0; i < 64; ++i)
        if (read_one(fd))
            return 7;
    if (close(fd) || prctl(PR_SET_NAME, "esch-e04-new", 0, 0, 0))
        return 8;
    for (i = 0; i < 64; ++i)
        if (fresh_read(argv[1]))
            return 9;
    if (prctl(PR_SET_NAME, "esch-e04-end", 0, 0, 0))
        return 10;
    puts("E04_WORKLOAD old_read=64 fresh_read=64");
    return 0;
}
