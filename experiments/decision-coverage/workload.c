/* Controlled local permission-check workload for a disposable lab VM. */
#include <stdio.h>
#include <unistd.h>
#include <sys/prctl.h>

int main(int argc, char **argv)
{
    if (argc != 2 || prctl(PR_SET_NAME, "escheator-e02a", 0, 0, 0))
        return 2;
    if (access(argv[1], R_OK))
        return 3;
    if (prctl(PR_SET_NAME, "escheator-e02b", 0, 0, 0))
        return 4;
    for (unsigned i = 0; i < 64; ++i)
        if (access(argv[1], R_OK))
            return 5;
    puts("E02_WORKLOAD cold=1 warm=64");
    return 0;
}
