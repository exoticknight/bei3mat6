#include <Security/Security.h>
#include <stdbool.h>
#include <sys/types.h>

// The owner checks while the direct child is still unreaped, so the PID
// identifies that particular spawn even if the child has already exited.
static bool child_has_signature(pid_t child, const char *requirement) {
    CFNumberRef pid = CFNumberCreate(NULL, kCFNumberIntType, &child);
    if (!pid) return false;
    const void *keys[] = {kSecGuestAttributePid};
    const void *values[] = {pid};
    CFDictionaryRef attributes = CFDictionaryCreate(NULL, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFStringRef expression = CFStringCreateWithCString(NULL, requirement, kCFStringEncodingASCII);
    SecCodeRef code = NULL;
    SecRequirementRef expected = NULL;
    bool valid = attributes && expression &&
        SecCodeCopyGuestWithAttributes(NULL, attributes, kSecCSDefaultFlags, &code) == errSecSuccess &&
        SecRequirementCreateWithString(expression, kSecCSDefaultFlags, &expected) == errSecSuccess &&
        SecCodeCheckValidity(code, kSecCSDefaultFlags, expected) == errSecSuccess;
    if (expected) CFRelease(expected);
    if (code) CFRelease(code);
    if (expression) CFRelease(expression);
    if (attributes) CFRelease(attributes);
    CFRelease(pid);
    return valid;
}
