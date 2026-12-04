//go:build darwin && cgo

#import <AppKit/AppKit.h>
#include <stdlib.h>
#include <string.h>

static NSPasteboardType const ownerType = @"io.github.exoticknight.bei3mat6.clipboard-owner";

static int write_to_pasteboard(NSPasteboard *board, const void *text, size_t size, const void *token) {
    @autoreleasepool {
        NSPasteboardItem *item = [[[NSPasteboardItem alloc] init] autorelease];
        NSData *secret = [NSData dataWithBytes:text length:size];
        NSData *marker = [NSData dataWithBytes:token length:16];
        NSData *flag = [NSData data];
        if (![item setData:secret forType:NSPasteboardTypeString] ||
            ![item setData:marker forType:ownerType] ||
            ![item setData:flag forType:@"org.nspasteboard.ConcealedType"]) {
            return 0;
        }
        NSInteger generation = [board prepareForNewContentsWithOptions:NSPasteboardContentsCurrentHostOnly];
        return generation == board.changeCount && [board writeObjects:@[item]];
    }
}

static int clear_owned_pasteboard(NSPasteboard *board, const void *token) {
    @autoreleasepool {
        NSInteger generation = board.changeCount;
        NSArray<NSPasteboardItem *> *items = board.pasteboardItems;
        if (items.count != 1) {
            return 0;
        }
        NSPasteboardItem *item = items.firstObject;
        if (![item.types containsObject:ownerType]) {
            return 0;
        }
        NSData *marker = [item dataForType:ownerType];
        if (generation != board.changeCount) {
            return 0;
        }
        if (!marker) {
            return -1;
        }
        if (marker.length != 16 || memcmp(marker.bytes, token, 16) != 0) {
            return 0;
        }
        return [board clearContents] != generation ? 1 : -1;
    }
}

int b3_pasteboard_write(const void *text, size_t size, const void *token) {
    @autoreleasepool {
        return write_to_pasteboard(NSPasteboard.generalPasteboard, text, size, token);
    }
}

int b3_pasteboard_clear(const void *token) {
    @autoreleasepool {
        return clear_owned_pasteboard(NSPasteboard.generalPasteboard, token);
    }
}

static void *read_pasteboard_image(NSPasteboard *board, size_t *size) {
    @autoreleasepool {
        NSInteger generation = board.changeCount;
        NSArray<NSPasteboardType> *formats = @[NSPasteboardTypePNG, @"public.jpeg", NSPasteboardTypeTIFF];
        for (NSPasteboardItem *item in board.pasteboardItems) {
            NSPasteboardType type = [item availableTypeFromArray:formats];
            if (!type) {
                continue;
            }
            NSData *data = [item dataForType:type];
            if (data.length == 0 || data.length > (16 << 20) || generation != board.changeCount) {
                return NULL;
            }
            void *copy = malloc(data.length);
            if (!copy) {
                return NULL;
            }
            memcpy(copy, data.bytes, data.length);
            *size = data.length;
            return copy;
        }
        return NULL;
    }
}

void *b3_pasteboard_image(size_t *size) {
    @autoreleasepool {
        return read_pasteboard_image(NSPasteboard.generalPasteboard, size);
    }
}

// The native acceptance seam creates a fresh named board. The shared general
// pasteboard is never returned by these functions.
void *b3_acceptance_board_create(void) {
    @autoreleasepool {
        return [[NSPasteboard pasteboardWithUniqueName] retain];
    }
}

void b3_acceptance_board_release(void *handle) {
    @autoreleasepool {
        NSPasteboard *board = (NSPasteboard *)handle;
        [board releaseGlobally];
        [board release];
    }
}

int b3_acceptance_board_write(void *handle, const void *text, size_t size, const void *token) {
    return write_to_pasteboard((NSPasteboard *)handle, text, size, token);
}

int b3_acceptance_board_clear(void *handle, const void *token) {
    return clear_owned_pasteboard((NSPasteboard *)handle, token);
}

int b3_acceptance_board_matches(void *handle, const char *expected) {
    @autoreleasepool {
        NSString *text = [(NSPasteboard *)handle stringForType:NSPasteboardTypeString];
        return expected ? [text isEqualToString:[NSString stringWithUTF8String:expected]] : text == nil;
    }
}

void *b3_acceptance_board_read_image(void *handle, size_t *size) {
    return read_pasteboard_image((NSPasteboard *)handle, size);
}

int b3_acceptance_board_set_png(void *handle, const void *bytes, size_t size) {
    @autoreleasepool {
        NSPasteboard *board = (NSPasteboard *)handle;
        [board clearContents];
        if (!size) return 1;
        return [board setData:[NSData dataWithBytes:bytes length:size] forType:NSPasteboardTypePNG];
    }
}

int b3_acceptance_board_replace(void *handle, const char *replacement) {
    @autoreleasepool {
        NSPasteboard *board = (NSPasteboard *)handle;
        [board clearContents];
        return [board setString:[NSString stringWithUTF8String:replacement] forType:NSPasteboardTypeString];
    }
}

int b3_acceptance_board_has_concealed(void *handle) {
    @autoreleasepool {
        NSPasteboard *board = (NSPasteboard *)handle;
        NSArray<NSPasteboardItem *> *items = board.pasteboardItems;
        if (items.count != 1) {
            return 0;
        }
        NSArray<NSPasteboardType> *types = items.firstObject.types;
        return [types containsObject:@"org.nspasteboard.ConcealedType"] &&
               [types containsObject:ownerType];
    }
}
