#import "capture_darwin.h"

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>
#import <ImageIO/ImageIO.h>
#import <ScreenCaptureKit/ScreenCaptureKit.h>

@interface B3CapturePanel : NSPanel
@end

@implementation B3CapturePanel
- (BOOL)canBecomeKeyWindow { return YES; }
@end

@interface B3CaptureView : NSView
@property(nonatomic, strong) NSImage *snapshot;
@property(nonatomic, copy) void (^selected)(NSRect);
@property(nonatomic, copy) void (^canceled)(void);
@property(nonatomic) NSPoint anchor;
@property(nonatomic) NSPoint pointer;
@property(nonatomic) BOOL dragging;
@end

@implementation B3CaptureView
- (BOOL)isFlipped { return YES; }
- (BOOL)isOpaque { return YES; }
- (BOOL)acceptsFirstMouse:(NSEvent *)event { return YES; }
- (BOOL)acceptsFirstResponder { return YES; }
- (void)resetCursorRects {
    [self addCursorRect:self.bounds cursor:NSCursor.crosshairCursor];
}
- (NSRect)selection {
    NSRect rect = NSMakeRect(MIN(self.anchor.x, self.pointer.x), MIN(self.anchor.y, self.pointer.y),
                             fabs(self.anchor.x - self.pointer.x), fabs(self.anchor.y - self.pointer.y));
    return NSIntersectionRect(self.bounds, rect);
}
- (void)drawRect:(NSRect)dirtyRect {
    [self.snapshot drawInRect:self.bounds fromRect:NSZeroRect operation:NSCompositingOperationCopy
                     fraction:1.0 respectFlipped:YES
                        hints:@{NSImageHintInterpolation: @(NSImageInterpolationNone)}];
    NSRect rect = [self selection];
    if (self.dragging && !NSIsEmptyRect(rect)) {
        NSBezierPath *outline = [NSBezierPath bezierPathWithRect:rect];
        [NSColor.blackColor setStroke];
        outline.lineWidth = 3;
        [outline stroke];
        [NSColor.whiteColor setStroke];
        outline.lineWidth = 1;
        [outline stroke];
    }
}
- (void)mouseDown:(NSEvent *)event {
    self.anchor = [self convertPoint:event.locationInWindow fromView:nil];
    self.pointer = self.anchor;
    self.dragging = YES;
    self.needsDisplay = YES;
}
- (void)mouseDragged:(NSEvent *)event {
    if (!self.dragging) return;
    self.pointer = [self convertPoint:event.locationInWindow fromView:nil];
    self.needsDisplay = YES;
}
- (void)mouseUp:(NSEvent *)event {
    if (!self.dragging) return;
    self.pointer = [self convertPoint:event.locationInWindow fromView:nil];
    self.dragging = NO;
    self.needsDisplay = YES;
    NSRect rect = [self selection];
    if (!NSIsEmptyRect(rect) && self.selected) self.selected(rect);
}
- (void)keyDown:(NSEvent *)event {
    if ([event.charactersIgnoringModifiers isEqualToString:@"\033"] && self.canceled) {
        self.canceled();
    } else {
        [super keyDown:event];
    }
}
@end

@interface B3CaptureSession : NSObject <NSWindowDelegate>
@property(nonatomic, strong) dispatch_semaphore_t ready;
@property(nonatomic, strong) NSData *png;
@property(nonatomic, strong) NSMutableArray<B3CapturePanel *> *panels;
@property(nonatomic, strong) id screenObserver;
@property(nonatomic, copy) NSArray<NSWindow *> *hiddenWindows;
@property(nonatomic) int status;
@property(nonatomic) BOOL finished;
@property(nonatomic) BOOL encoding;
@property(nonatomic) size_t maxBytes;
@property(nonatomic) size_t maxEdge;
@property(nonatomic) size_t maxPixels;
@end

@implementation B3CaptureSession

- (void)closePanels {
    for (B3CapturePanel *panel in self.panels) {
        panel.delegate = nil;
        [panel close];
    }
    [self.panels removeAllObjects];
}

- (void)finish:(int)status png:(NSData *)png {
    if (self.finished) return;
    self.finished = YES;
    if (self.screenObserver) {
        [NSNotificationCenter.defaultCenter removeObserver:self.screenObserver];
        self.screenObserver = nil;
    }
    [self closePanels];
    for (NSWindow *window in self.hiddenWindows) {
        [window orderFront:nil];
    }
    self.hiddenWindows = nil;
    self.status = status;
    self.png = png;
    dispatch_semaphore_signal(self.ready);
}

- (void)windowWillClose:(NSNotification *)notification {
    [self finish:B3CaptureCanceled png:nil];
}

- (void)selectRect:(NSRect)rect frame:(CGImageRef)frame points:(NSSize)points {
    if (self.finished || self.encoding) return;

    size_t frameWidth = CGImageGetWidth(frame);
    size_t frameHeight = CGImageGetHeight(frame);
    CGFloat sx = (CGFloat)frameWidth / points.width;
    CGFloat sy = (CGFloat)frameHeight / points.height;
    CGFloat left = MAX(0, floor(NSMinX(rect) * sx));
    CGFloat top = MAX(0, floor(NSMinY(rect) * sy));
    size_t width = MIN((CGFloat)frameWidth, ceil(NSMaxX(rect) * sx)) - left;
    size_t height = MIN((CGFloat)frameHeight, ceil(NSMaxY(rect) * sy)) - top;
    if (width == 0 || height == 0) return;
    if (width > self.maxEdge || height > self.maxEdge || width * height > self.maxPixels) {
        [self finish:B3CaptureTooLarge png:nil];
        return;
    }
    CGImageRef crop = CGImageCreateWithImageInRect(frame, CGRectMake(left, top, width, height));
    if (!crop) {
        [self finish:B3CaptureFailed png:nil];
        return;
    }
    self.encoding = YES;
    [self closePanels];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        @autoreleasepool {
            NSMutableData *data = [NSMutableData data];
            CGImageDestinationRef dest = CGImageDestinationCreateWithData(
                (__bridge CFMutableDataRef)data, CFSTR("public.png"), 1, NULL);
            BOOL encoded = NO;
            if (dest) {
                CGImageDestinationAddImage(dest, crop, NULL);
                encoded = CGImageDestinationFinalize(dest);
                CFRelease(dest);
            }
            CGImageRelease(crop);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (!encoded) {
                    [self finish:B3CaptureFailed png:nil];
                } else if (data.length > self.maxBytes) {
                    [self finish:B3CaptureTooLarge png:nil];
                } else {
                    [self finish:B3CaptureOK png:data];
                }
            });
        }
    });
}

- (B3CapturePanel *)panelForScreen:(NSScreen *)screen frame:(CGImageRef)image {
    B3CapturePanel *panel = [[B3CapturePanel alloc] initWithContentRect:screen.frame
        styleMask:NSWindowStyleMaskBorderless backing:NSBackingStoreBuffered defer:NO];
    panel.releasedWhenClosed = NO;
    panel.level = NSScreenSaverWindowLevel;
    panel.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces |
        NSWindowCollectionBehaviorFullScreenAuxiliary | NSWindowCollectionBehaviorIgnoresCycle;
    panel.hasShadow = NO;
    panel.opaque = YES;
    panel.delegate = self;
    [panel setFrame:screen.frame display:NO];

    NSSize points = screen.frame.size;
    B3CaptureView *view = [[B3CaptureView alloc] initWithFrame:NSMakeRect(0, 0, points.width, points.height)];
    view.snapshot = [[NSImage alloc] initWithCGImage:image size:points];
    id originalFrame = (__bridge id)image;
    __weak B3CaptureSession *weakSession = self;
    view.selected = ^(NSRect rect) {
        [weakSession selectRect:rect frame:(__bridge CGImageRef)originalFrame points:points];
    };
    view.canceled = ^{
        [weakSession finish:B3CaptureCanceled png:nil];
    };
    panel.contentView = view;
    return panel;
}

- (void)showPanels {
    NSPoint pointer = NSEvent.mouseLocation;
    B3CapturePanel *focus = self.panels.firstObject;
    for (B3CapturePanel *panel in self.panels) {
        if (NSPointInRect(pointer, panel.frame)) focus = panel;
        [panel orderFrontRegardless];
    }
    if (!focus) {
        [self finish:B3CaptureUnavailable png:nil];
        return;
    }
    if (@available(macOS 14.0, *)) [NSApp activate];
    [focus makeKeyAndOrderFront:nil];
    [focus makeFirstResponder:focus.contentView];
}

- (void)captureDisplays:(SCShareableContent *)content API_AVAILABLE(macos(14.0)) {
    NSString *bundleID = NSBundle.mainBundle.bundleIdentifier;
    pid_t pid = NSProcessInfo.processInfo.processIdentifier;
    NSMutableArray<SCRunningApplication *> *excludedApps = [NSMutableArray array];
    for (SCRunningApplication *app in content.applications) {
        if (app.processID == pid || (bundleID && [app.bundleIdentifier isEqualToString:bundleID])) {
            [excludedApps addObject:app];
        }
    }

    dispatch_group_t captures = dispatch_group_create();
    for (NSScreen *screen in NSScreen.screens) {
        NSNumber *displayID = screen.deviceDescription[@"NSScreenNumber"];
        SCDisplay *source = nil;
        for (SCDisplay *candidate in content.displays) {
            if (candidate.displayID == displayID.unsignedIntValue) {
                source = candidate;
                break;
            }
        }
        if (!source) continue;

        SCContentFilter *filter = [[SCContentFilter alloc] initWithDisplay:source
            excludingApplications:excludedApps exceptingWindows:@[]];
        SCStreamConfiguration *config = [SCStreamConfiguration new];
        config.width = lround(NSWidth(source.frame) * filter.pointPixelScale);
        config.height = lround(NSHeight(source.frame) * filter.pointPixelScale);
        config.showsCursor = NO;
        if (!config.width || !config.height) continue;

        dispatch_group_enter(captures);
        [SCScreenshotManager captureImageWithFilter:filter configuration:config
            completionHandler:^(CGImageRef image, NSError *error) {
                // The framework owns the callback's image until it returns.
                if (image) CGImageRetain(image);
                dispatch_async(dispatch_get_main_queue(), ^{
                    if (!self.finished) {
                        if (image) {
                            [self.panels addObject:[self panelForScreen:screen frame:image]];
                        } else {
                            [self finish:CGPreflightScreenCaptureAccess() ? B3CaptureFailed : B3CaptureDenied png:nil];
                        }
                    }
                    if (image) CGImageRelease(image);
                    dispatch_group_leave(captures);
                });
            }];
    }
    dispatch_group_notify(captures, dispatch_get_main_queue(), ^{
        if (!self.finished) [self showPanels];
    });
}

- (void)begin {
    if (self.finished) return;
    if (@available(macOS 14.0, *)) {
        if (!CGPreflightScreenCaptureAccess()) {
            [self finish:B3CaptureDenied png:nil];
            CGRequestScreenCaptureAccess();
            return;
        }
        self.panels = [NSMutableArray array];
        __weak B3CaptureSession *weakSession = self;
        self.screenObserver = [NSNotificationCenter.defaultCenter
            addObserverForName:NSApplicationDidChangeScreenParametersNotification object:nil
            queue:nil usingBlock:^(NSNotification *notification) {
                [weakSession finish:B3CaptureCanceled png:nil];
            }];

        NSMutableArray<NSWindow *> *hidden = [NSMutableArray array];
        for (NSWindow *window in NSApp.windows) {
            if (window.visible && !window.parentWindow) {
                [hidden addObject:window];
                [window orderOut:nil];
            }
        }
        self.hiddenWindows = hidden;

        // Give the WindowServer time to present the desktop after ordering our
        // windows out. ScreenCaptureKit may omit transient panels from its list.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 34 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
            if (self.finished) return;
            [SCShareableContent getShareableContentExcludingDesktopWindows:NO onScreenWindowsOnly:YES
                completionHandler:^(SCShareableContent *content, NSError *error) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        if (self.finished) return;
                        if (content) {
                            [self captureDisplays:content];
                        } else {
                            [self finish:CGPreflightScreenCaptureAccess() ? B3CaptureFailed : B3CaptureDenied png:nil];
                        }
                    });
                }];
        });
    } else {
        [self finish:B3CaptureUnavailable png:nil];
    }
}
@end

void *b3CaptureStart(size_t maxBytes, size_t maxEdge, size_t maxPixels) {
    B3CaptureSession *session = [B3CaptureSession new];
    session.ready = dispatch_semaphore_create(0);
    session.maxBytes = maxBytes;
    session.maxEdge = maxEdge;
    session.maxPixels = maxPixels;
    dispatch_async(dispatch_get_main_queue(), ^{ [session begin]; });
    return (__bridge_retained void *)session;
}

void *b3CaptureWait(void *handle, size_t *length, int *status) {
    B3CaptureSession *session = (__bridge B3CaptureSession *)handle;
    dispatch_semaphore_wait(session.ready, DISPATCH_TIME_FOREVER);
    *status = session.status;
    *length = session.png.length;
    return (void *)session.png.bytes;
}

void b3CaptureCancel(void *handle) {
    B3CaptureSession *session = (__bridge B3CaptureSession *)handle;
    dispatch_async(dispatch_get_main_queue(), ^{ [session finish:B3CaptureCanceled png:nil]; });
}

void b3CaptureRelease(void *handle) {
    CFBridgingRelease(handle);
}
