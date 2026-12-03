// macOS libproc lifetime counters. A terminated child must be queried before reap.
#include <libproc.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>

int main(int argc, char **argv) {
    struct rusage_info_v4 sample = {0};
    if (argc != 2 || proc_pid_rusage(atoi(argv[1]), RUSAGE_INFO_V4, (rusage_info_t *)&sample)) {
        perror("proc_pid_rusage");
        return 1;
    }
    printf("{\"peak_physical_footprint_bytes\":%llu,\"disk_write_bytes\":%llu,\"logical_write_bytes\":%llu}\n",
           sample.ri_lifetime_max_phys_footprint, sample.ri_diskio_byteswritten, sample.ri_logical_writes);
    return 0;
}
