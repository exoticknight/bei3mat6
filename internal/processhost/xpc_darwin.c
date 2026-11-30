//go:build darwin && cgo

#include "xpc_darwin.h"
#include "child-identity.h"
#include <Security/Security.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <mach/mach.h>
#include <stdbool.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#include <xpc/xpc.h>

#define B3_PARSER_SERVICE "io.github.exoticknight.bei3mat6.parser"

static void hash_requirement(char *requirement, const UInt8 *bytes) {
    strcpy(requirement, "cdhash H\"0000000000000000000000000000000000000000\"");
    const char *hex = "0123456789abcdef";
    for (size_t i = 0; i < 20; i++) {
        requirement[9 + 2 * i] = hex[bytes[i] >> 4];
        requirement[10 + 2 * i] = hex[bytes[i] & 15];
    }
}

int b3_verify_key_worker(pid_t child, const void *hash) {
    char requirement[51];
    hash_requirement(requirement, hash);
    return child_has_signature(child, requirement);
}

static bool has_entitlement(SecTaskRef task, CFStringRef name) {
    CFTypeRef value = SecTaskCopyValueForEntitlement(task, name, NULL);
    bool enabled = value && CFEqual(value, kCFBooleanTrue);
    if (value) CFRelease(value);
    return enabled;
}

static bool restricted_signature(bool parser) {
    SecTaskRef task = SecTaskCreateFromSelf(NULL);
    if (!task) return false;
    bool result = has_entitlement(task, CFSTR("com.apple.security.app-sandbox")) == parser &&
        has_entitlement(task, CFSTR("com.apple.security.inherit")) == parser &&
        !has_entitlement(task, CFSTR("com.apple.security.get-task-allow")) &&
        !has_entitlement(task, CFSTR("com.apple.security.cs.disable-library-validation"));
    CFRelease(task);
    return result;
}

int b3_harden(void) {
    SecCodeRef self = NULL;
    CFDictionaryRef info = NULL;
    int result = EPERM;
    if (!restricted_signature(false) ||
        SecCodeCopySelf(kSecCSDefaultFlags, &self) != errSecSuccess) return result;
    if (SecCodeCheckValidity(self, kSecCSDefaultFlags, NULL) == errSecSuccess &&
        SecCodeCopySigningInformation(self, kSecCSSigningInformation, &info) == errSecSuccess &&
        CFDictionaryContainsKey(info, kSecCodeInfoRuntimeVersion)) {
        struct rlimit core = {0, 0};
        if (setrlimit(RLIMIT_CORE, &core) == 0) result = 0;
        else result = errno;
    }
    if (info) CFRelease(info);
    CFRelease(self);
    return result;
}

int b3_parser_entitlements(void) {
    return restricted_signature(true);
}

int b3_task_port_error(pid_t target) {
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t status = task_for_pid(mach_task_self(), target, &task);
    if (MACH_PORT_VALID(task)) mach_port_deallocate(mach_task_self(), task);
    return status;
}

static int require_service_signature(xpc_connection_t connection, const char *path, const void *expected) {
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), true);
    if (!url) return EINVAL;
    SecStaticCodeRef code = NULL;
    CFDictionaryRef info = NULL;
    int result = EPERM;
    if (SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code) == errSecSuccess &&
        SecStaticCodeCheckValidity(code, kSecCSStrictValidate | kSecCSCheckNestedCode, NULL) == errSecSuccess &&
        SecCodeCopySigningInformation(code, kSecCSSigningInformation, &info) == errSecSuccess) {
        CFDataRef hash = CFDictionaryGetValue(info, kSecCodeInfoUnique);
        CFStringRef identifier = CFDictionaryGetValue(info, kSecCodeInfoIdentifier);
        if (identifier && CFEqual(identifier, CFSTR(B3_PARSER_SERVICE)) && hash &&
            CFDataGetLength(hash) == 20 && memcmp(CFDataGetBytePtr(hash), expected, 20) == 0) {
            char requirement[51];
            hash_requirement(requirement, CFDataGetBytePtr(hash));
            result = xpc_connection_set_peer_code_signing_requirement(connection, requirement);
        }
    }
    if (info) CFRelease(info);
    if (code) CFRelease(code);
    CFRelease(url);
    return result;
}

// The peer is authenticated before Go writes any bytes to the job input.
int b3_parser_start(const char *path, const void *hash, int input, int output, int lease, int completion, pid_t *pid) {
    xpc_connection_t connection = xpc_connection_create(B3_PARSER_SERVICE, NULL);
    if (!connection) return EIO;
    int result = require_service_signature(connection, path, hash);
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) { (void)event; });
    xpc_connection_activate(connection);
    if (result == 0) {
        dispatch_semaphore_t ready = dispatch_semaphore_create(0);
        dispatch_retain(ready);
        __block int error = EIO;
        __block pid_t child = 0;
        xpc_object_t request = xpc_dictionary_create_empty();
        xpc_dictionary_set_uint64(request, "version", 1);
        xpc_dictionary_set_fd(request, "input", input);
        xpc_dictionary_set_fd(request, "output", output);
        xpc_dictionary_set_fd(request, "lease", lease);
        xpc_dictionary_set_fd(request, "completion", completion);
        xpc_connection_send_message_with_reply(connection, request, NULL, ^(xpc_object_t reply) {
            if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY &&
                xpc_dictionary_get_uint64(reply, "version") == 1) {
                error = (int)xpc_dictionary_get_int64(reply, "error");
                child = (pid_t)xpc_dictionary_get_int64(reply, "pid");
            }
            dispatch_semaphore_signal(ready);
            dispatch_release(ready);
        });
        xpc_release(request);
        if (dispatch_semaphore_wait(ready, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC)) == 0) {
            result = error ? error : (child > 0 ? 0 : EPROTO);
            *pid = child;
        } else {
            result = ETIMEDOUT;
        }
        dispatch_release(ready);
    }
    // The leased job survives this connection only while its private lease is open.
    xpc_connection_cancel(connection);
    xpc_release(connection);
    return result;
}
