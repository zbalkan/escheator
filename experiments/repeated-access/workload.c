/* Compare ordinary reads of a disposable local file. No policy changes. */
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <unistd.h>

static int read_one(int fd)
{
    char byte;
    return pread(fd, &byte, 1, 0) == 1 ? 0 : -1;
}

int main(int argc, char **argv)
{
    if (argc != 2 || prctl(PR_SET_NAME, "esch-e03-open", 0, 0, 0))
        return 2;
    for (unsigned i = 0; i < 64; ++i) {
        int fd = open(argv[1], O_RDONLY);
        if (fd < 0 || read_one(fd) || close(fd))
            return 3;
    }
    if (prctl(PR_SET_NAME, "esch-e03-setup", 0, 0, 0))
        return 4;
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0 || prctl(PR_SET_NAME, "esch-e03-reuse", 0, 0, 0))
        return 5;
    for (unsigned i = 0; i < 64; ++i)
        if (read_one(fd))
            return 6;
    if (close(fd) || prctl(PR_SET_NAME, "esch-e03-end", 0, 0, 0))
        return 7;
    puts("E03_WORKLOAD open_read=64 reuse_read=64");
    return 0;
}
