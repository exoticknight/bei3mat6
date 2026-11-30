#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <xpc/xpc.h>
#include "child-identity.h"

#ifndef B3_RUNTIME_CDHASH
#error runtime signing hash is required
#endif

static char parser[PATH_MAX];

static int spawn_parser(int input, int output, pid_t *pid) {
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t files;
    int rc = posix_spawnattr_init(&attr);
    if (rc) return rc;
    rc = posix_spawn_file_actions_init(&files);
    if (!rc) {
        rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETPGROUP);
        if (!rc) rc = posix_spawnattr_setpgroup(&attr, 0);
        if (!rc) rc = posix_spawn_file_actions_adddup2(&files, input, STDIN_FILENO);
        if (!rc) rc = posix_spawn_file_actions_adddup2(&files, output, STDOUT_FILENO);
        if (!rc) rc = posix_spawn_file_actions_addopen(&files, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
        char *const args[] = {parser, NULL};
        char *const env[] = {NULL};
        if (!rc) rc = posix_spawn(pid, parser, &files, &attr, args, env);
        posix_spawn_file_actions_destroy(&files);
    }
    posix_spawnattr_destroy(&attr);
    return rc;
}

static uint32_t reap(pid_t pid, int lease) {
    struct pollfd event = {.fd = lease, .events = POLLIN | POLLHUP};
    const uint64_t deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 15 * NSEC_PER_SEC;
    for (;;) {
        siginfo_t info = {0};
        if (waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0) {
            if (info.si_pid == pid) break;
        } else if (errno != EINTR) {
            return UINT32_MAX;
        }
        if (poll(&event, 1, 10) != 0 || clock_gettime_nsec_np(CLOCK_UPTIME_RAW) >= deadline) break;
    }
    // Reserve the group identity by keeping the leader unreaped until the
    // signal is sent. A job's remaining group cannot outlive its lease.
    bool signaled = kill(-pid, SIGKILL) == 0 || errno == ESRCH;
    if (!signaled) kill(pid, SIGKILL);
    int status;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return UINT32_MAX;
    }
    if (!signaled && (kill(-pid, 0) == 0 || errno != ESRCH)) return UINT32_MAX;
    return WIFEXITED(status) ? WEXITSTATUS(status) : (uint32_t)(128 + WTERMSIG(status));
}

static int descriptor(xpc_object_t request, const char *key) {
    int fd = xpc_dictionary_dup_fd(request, key);
    if (fd < 0) return -1;
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    close(fd);
    return copy;
}

static void launch_job(xpc_connection_t connection, xpc_object_t request) {
    xpc_object_t response = xpc_dictionary_create_reply(request);
    if (!response) return;
    int input = descriptor(request, "input");
    int output = descriptor(request, "output");
    int lease = descriptor(request, "lease");
    int completion = descriptor(request, "completion");
    pid_t pid = 0;
    int error = EINVAL;
    if (input >= 0 && output >= 0 && lease >= 0 && completion >= 0 &&
        xpc_dictionary_get_uint64(request, "version") == 1) {
        error = spawn_parser(input, output, &pid);
        if (!error && !child_has_signature(pid, "cdhash H\"" B3_JOB_CDHASH "\"")) {
            kill(-pid, SIGKILL);
            while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
            error = EPERM;
        }
    }
    if (input >= 0) close(input);
    if (output >= 0) close(output);
    if (!error) xpc_transaction_begin();
    xpc_dictionary_set_uint64(response, "version", 1);
    xpc_dictionary_set_int64(response, "error", error);
    xpc_dictionary_set_int64(response, "pid", pid);
    xpc_connection_send_message(connection, response);
    xpc_release(response);
    if (error) {
        if (lease >= 0) close(lease);
        if (completion >= 0) close(completion);
        return;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        uint32_t status = reap(pid, lease);
        close(lease);
        if (status != UINT32_MAX) {
            unsigned char value[] = {status, status >> 8, status >> 16, status >> 24};
            ssize_t written;
            do {
                written = write(completion, value, sizeof(value));
            } while (written < 0 && errno == EINTR);
        }
        close(completion);
        xpc_transaction_end();
    });
}

static void accept_connection(xpc_connection_t peer) {
    int error = xpc_connection_set_peer_code_signing_requirement(peer,
        "cdhash H\"" B3_RUNTIME_CDHASH "\" or cdhash H\"" B3_WORKER_CDHASH "\"");
    __block bool used = false;
    xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
        if (error || used || xpc_get_type(event) != XPC_TYPE_DICTIONARY) {
            xpc_connection_cancel(peer);
            return;
        }
        used = true;
        launch_job(peer, event);
    });
    xpc_connection_activate(peer);
    if (error) xpc_connection_cancel(peer);
}

int main(void) {
    uint32_t length = sizeof(parser);
    if (_NSGetExecutablePath(parser, &length) != 0) return 1;
    char *name = strrchr(parser, '/');
    if (!name || (size_t)(name - parser) + sizeof("/parser-job") > sizeof(parser)) return 1;
    strcpy(name, "/parser-job");
    signal(SIGPIPE, SIG_IGN);
    xpc_main(accept_connection);
}
