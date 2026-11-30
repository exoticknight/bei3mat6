#include <sys/types.h>

int b3_harden(void);
int b3_parser_entitlements(void);
int b3_task_port_error(pid_t target);
int b3_verify_key_worker(pid_t child, const void *hash);
int b3_parser_start(const char *service_path, const void *hash, int input, int output, int lease, int completion, pid_t *pid);
