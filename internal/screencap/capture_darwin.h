#pragma once

#include <stddef.h>

enum {
    B3CaptureFailed,
    B3CaptureOK,
    B3CaptureCanceled,
    B3CaptureDenied,
    B3CaptureUnavailable,
    B3CaptureTooLarge,
};

void *b3CaptureStart(size_t maxBytes, size_t maxEdge, size_t maxPixels);
void *b3CaptureWait(void *session, size_t *length, int *status);
void b3CaptureCancel(void *session);
void b3CaptureRelease(void *session);
