//go:build darwin && cgo

#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#include <dispatch/dispatch.h>
#include <libproc.h>
#include <stdint.h>
#include <stdatomic.h>
#include <string.h>

static void send_key(NSWindow *window, NSString *characters, unsigned short keyCode, NSUInteger flags) {
    @autoreleasepool {
        for (NSUInteger type = NSEventTypeKeyDown; type <= NSEventTypeKeyUp; type++) {
            NSEvent *event = [NSEvent keyEventWithType:type location:NSZeroPoint
                                      modifierFlags:flags timestamp:0
                                       windowNumber:window.windowNumber context:nil
                                         characters:characters charactersIgnoringModifiers:characters
                                          isARepeat:NO keyCode:keyCode];
            [window sendEvent:event];
        }
    }
}

void b3_acceptance_command_save(uintptr_t handle) {
    send_key((NSWindow *)handle, @"s", 1, NSEventModifierFlagCommand);
}

void b3_acceptance_escape(uintptr_t handle) {
    send_key((NSWindow *)handle, @"\033", 53, 0);
}

void b3_acceptance_tab(uintptr_t handle, int reverse) {
    send_key((NSWindow *)handle, @"\t", 48, reverse ? NSEventModifierFlagShift : 0);
}

void b3_acceptance_activate_key(uintptr_t handle) {
    if (@available(macOS 14.0, *)) {
        [NSApp activate];
    } else {
        [NSApp activateIgnoringOtherApps:YES];
    }
    [((NSWindow *)handle) makeKeyAndOrderFront:nil];
}

void b3_acceptance_make_key(uintptr_t handle) {
    NSWindow *window = (NSWindow *)handle;
    if (!window.isKeyWindow) [window makeKeyWindow];
}

void b3_acceptance_ignore_persistent_state(void) {
    @autoreleasepool {
        NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
        NSMutableDictionary *arguments = [[defaults volatileDomainForName:NSArgumentDomain] mutableCopy] ?: [NSMutableDictionary dictionary];
        arguments[@"ApplePersistenceIgnoreState"] = @YES;
        arguments[@"NSQuitAlwaysKeepsWindows"] = @NO;
        [defaults setVolatileDomain:arguments forName:NSArgumentDomain];
    }
}

char *b3_acceptance_focused_label(uintptr_t handle) {
    @autoreleasepool {
        id responder = ((NSWindow *)handle).firstResponder;
        if (![responder respondsToSelector:@selector(accessibilityFocusedUIElement)]) return NULL;
        id focused = [responder accessibilityFocusedUIElement];
        NSString *name = [focused respondsToSelector:@selector(accessibilityLabel)] ? [focused accessibilityLabel] : nil;
        if (!name.length && [focused respondsToSelector:@selector(accessibilityTitle)]) {
            name = [focused accessibilityTitle];
        }
        const char *label = name.UTF8String;
        return label ? strdup(label) : NULL;
    }
}

static id find_labeled_element(id element, NSString *label, int depth) {
    if (depth == 0 || ![element respondsToSelector:@selector(accessibilityChildren)]) return nil;
    if ([element respondsToSelector:@selector(accessibilityLabel)] &&
        [[element accessibilityLabel] isEqualToString:label]) return element;
    if ([element respondsToSelector:@selector(accessibilityTitle)] &&
        [[element accessibilityTitle] isEqualToString:label]) return element;
    for (id child in [element accessibilityChildren]) {
        id match = find_labeled_element(child, label, depth - 1);
        if (match) return match;
    }
    return nil;
}

int b3_acceptance_control_frame(uintptr_t handle, const char *name, double *frame) {
    @autoreleasepool {
        NSWindow *window = (NSWindow *)handle;
        id control = find_labeled_element(window.contentView, [NSString stringWithUTF8String:name], 32);
        if (![control respondsToSelector:@selector(accessibilityFrame)]) return 0;
        NSRect bounds = [control accessibilityFrame];
        frame[0] = bounds.origin.x;
        frame[1] = bounds.origin.y;
        frame[2] = bounds.size.width;
        frame[3] = bounds.size.height;
        return !NSIsEmptyRect(bounds);
    }
}

int b3_acceptance_check_box(uintptr_t handle, const char *name) {
    @autoreleasepool {
        NSWindow *window = (NSWindow *)handle;
        NSString *label = [NSString stringWithUTF8String:name];
        NSMutableArray *pending = [NSMutableArray arrayWithObject:window.contentView];
        while (pending.count) {
            id element = pending.lastObject;
            [pending removeLastObject];
            if ([element respondsToSelector:@selector(accessibilityRole)] &&
                [[element accessibilityRole] isEqual:NSAccessibilityCheckBoxRole] &&
                ([[element accessibilityLabel] isEqual:label] || [[element accessibilityTitle] isEqual:label])) {
                [element setAccessibilityFocused:YES];
                send_key(window, @" ", 49, 0);
                return 1;
            }
            if ([element respondsToSelector:@selector(accessibilityChildren)]) {
                NSArray *children = [element accessibilityChildren];
                if (children.count) [pending addObjectsFromArray:children];
            }
        }
        return 0;
    }
}

int b3_acceptance_press_popup(uintptr_t handle, const char *name) {
    @autoreleasepool {
        NSWindow *window = (NSWindow *)handle;
        NSString *label = [NSString stringWithUTF8String:name];
        NSMutableArray *pending = [NSMutableArray arrayWithObject:window.contentView];
        while (pending.count > 0) {
            id element = pending.lastObject;
            [pending removeLastObject];
            if ([element respondsToSelector:@selector(accessibilityRole)] &&
                [[element accessibilityRole] isEqualToString:NSAccessibilityPopUpButtonRole] &&
                ([[element accessibilityLabel] isEqualToString:label] ||
                 [[element accessibilityTitle] isEqualToString:label])) {
                return [element accessibilityPerformPress] ? 1 : 0;
            }
            if ([element respondsToSelector:@selector(accessibilityChildren)]) {
                NSArray *children = [element accessibilityChildren];
                if (children.count) [pending addObjectsFromArray:children];
            }
        }
        return 0;
    }
}

int b3_acceptance_control(uintptr_t handle, const char *name, const char *text, int query) {
    @autoreleasepool {
        NSWindow *window = (NSWindow *)handle;
        id responder = window.firstResponder;
        id control = find_labeled_element(window.contentView, [NSString stringWithUTF8String:name], 32);
        if (!control) return 0;
        if (query) return 1;
        if (!text) return [control accessibilityPerformPress] ? 1 : 0;
        if (![responder conformsToProtocol:@protocol(NSTextInputClient)]) return 0;
        if ([responder accessibilityFocusedUIElement] != control) {
            [control setAccessibilityFocused:YES];
            return 0;
        }
        [(id<NSTextInputClient>)responder insertText:[NSString stringWithUTF8String:text]
                                      replacementRange:NSMakeRange(NSNotFound, 0)];
        return 1;
    }
}

int b3_acceptance_replace_text(uintptr_t handle, const char *name, const char *text) {
    @autoreleasepool {
        NSWindow *window = (NSWindow *)handle;
        id control = find_labeled_element(window.contentView, [NSString stringWithUTF8String:name], 32);
        if (!control) return 0;
        id responder = window.firstResponder;
        if (![responder conformsToProtocol:@protocol(NSTextInputClient)] &&
            [window.contentView conformsToProtocol:@protocol(NSTextInputClient)]) {
            [window makeFirstResponder:window.contentView];
            responder = window.firstResponder;
        }
        if (![responder conformsToProtocol:@protocol(NSTextInputClient)]) return 0;
        id focused = [responder accessibilityFocusedUIElement];
        NSString *label = [NSString stringWithUTF8String:name];
        if (focused != control && ![[focused accessibilityLabel] isEqualToString:label] &&
            ![[focused accessibilityTitle] isEqualToString:label]) {
            [control setAccessibilityFocused:YES];
            return 0;
        }
        send_key(window, @"a", 0, NSEventModifierFlagCommand);
        if (text[0]) {
            [(id<NSTextInputClient>)responder insertText:[NSString stringWithUTF8String:text]
                                      replacementRange:NSMakeRange(NSNotFound, 0)];
        } else {
            send_key(window, @"\177", 51, 0);
        }
        return 1;
    }
}

static id find_labeled_button(id element, NSString *label, int depth) {
    if (depth == 0 || ![element respondsToSelector:@selector(accessibilityChildren)]) return nil;
    if ([element respondsToSelector:@selector(accessibilityRole)] &&
        [[element accessibilityRole] isEqualToString:NSAccessibilityButtonRole] &&
        (([element respondsToSelector:@selector(accessibilityTitle)] && [[element accessibilityTitle] isEqualToString:label]) ||
         ([element respondsToSelector:@selector(accessibilityLabel)] && [[element accessibilityLabel] isEqualToString:label]))) {
        return element;
    }
    for (id child in [element accessibilityChildren]) {
        id match = find_labeled_button(child, label, depth - 1);
        if (match) return match;
    }
    return nil;
}

int b3_acceptance_click_control(uintptr_t handle, const char *name) {
    @autoreleasepool {
        NSWindow *window = (NSWindow *)handle;
        NSString *label = [NSString stringWithUTF8String:name];
        // Some risk forms deliberately use the same text for their title and
        // submit button. A click should hit the actual button in that case.
        id control = find_labeled_button(window.contentView, label, 32);
        if (!control) control = find_labeled_element(window.contentView, label, 32);
        if (!control || ![control isAccessibilityEnabled]) return 0;
        NSRect frame = [control accessibilityFrame];
        NSPoint point = [window convertPointFromScreen:NSMakePoint(NSMidX(frame), NSMidY(frame))];
        if (NSIsEmptyRect(frame) || !NSPointInRect(point, window.contentView.frame)) return 0;
        for (NSUInteger type = NSEventTypeLeftMouseDown; type <= NSEventTypeLeftMouseUp; type++) {
            NSEvent *event = [NSEvent mouseEventWithType:type location:point modifierFlags:0
                                             timestamp:NSProcessInfo.processInfo.systemUptime
                                          windowNumber:window.windowNumber context:nil
                                            eventNumber:0 clickCount:1 pressure:1.0];
            [window sendEvent:event];
        }
        return 1;
    }
}

int b3_acceptance_generator_menu(void) {
    @autoreleasepool {
        NSMenu *menu = [[NSApp.mainMenu itemWithTitle:@"工具"] submenu];
        NSInteger index = [menu indexOfItemWithTitle:@"密码生成器"];
        if (!menu || index < 0) return 0;
        [menu performActionForItemAtIndex:index];
        return 1;
    }
}

void b3_acceptance_close_window(uintptr_t handle) {
    [((NSWindow *)handle) performClose:nil];
}

int b3_acceptance_unlock_access(uintptr_t handle, const char *fixture, int action) {
    @autoreleasepool {
        id responder = ((NSWindow *)handle).firstResponder;
        if (![responder conformsToProtocol:@protocol(NSTextInputClient)]) return 0;
        id field = find_labeled_element(responder, @"输入主密码", 32);
        if (!field || ![[field accessibilitySubrole] isEqualToString:NSAccessibilitySecureTextFieldSubrole]) return 0;
        NSString *password = [NSString stringWithUTF8String:fixture];
        if (action == 0) {
            [field setAccessibilityFocused:YES];
            return 1;
        }
        if (action == 1 || action == 4) {
            if ([responder accessibilityFocusedUIElement] != field) return 0;
            [(id<NSTextInputClient>)responder insertText:password replacementRange:NSMakeRange(NSNotFound, 0)];
            return 1;
        }
        if (action == 2) {
            send_key((NSWindow *)handle, @"a", 0, NSEventModifierFlagCommand);
            return 1;
        }
        if (action == 5) {
            id unlock = find_labeled_element(responder, @"解锁密码库", 32);
            return [unlock accessibilityPerformPress] ? 1 : 0;
        }
        id<NSTextInputClient> input = responder;
        if ([input selectedRange].length != 0) return -1;
        NSRange range = NSMakeRange(0, password.length);
        NSCharacterSet *unmasked = [[NSCharacterSet characterSetWithCharactersInString:@"•●*"] invertedSet];
        NSString *value = [field accessibilityValue];
        NSString *selected = [field accessibilitySelectedText];
        NSString *plain = [field accessibilityStringForRange:range];
        NSString *attributed = [[field accessibilityAttributedStringForRange:range] string];
        NSString *inputText = [[input attributedSubstringForProposedRange:range actualRange:NULL] string];
        for (NSString *text in @[value ?: @"", selected ?: @"", plain ?: @"", attributed ?: @"", inputText ?: @""]) {
            if ([text rangeOfCharacterFromSet:unmasked].location != NSNotFound) return -1;
        }
        return 1;
    }
}

int b3_acceptance_compose_search(uintptr_t handle, int action) {
    @autoreleasepool {
        id responder = ((NSWindow *)handle).firstResponder;
        if (![responder conformsToProtocol:@protocol(NSTextInputClient)]) return 0;
        id<NSTextInputClient> input = responder;
        NSRange automatic = NSMakeRange(NSNotFound, 0);
        switch (action) {
            case 0: {
                id search = find_labeled_element(responder, @"搜索条目", 32);
                if (![search respondsToSelector:@selector(setAccessibilityFocused:)]) return 0;
                [search setAccessibilityFocused:YES];
                return 1;
            }
            case 1:
                [input setMarkedText:@"ce" selectedRange:NSMakeRange(2, 0) replacementRange:automatic];
                return 1;
            case 2:
                return [input hasMarkedText] && [input markedRange].length == 2;
            case 3:
                [input insertText:@"测试" replacementRange:automatic];
                return 1;
            case 4:
                return ![input hasMarkedText];
        }
        return 0;
    }
}

static void cancel_file_sheet(NSWindow *window, NSString *title, int attempts) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 50 * NSEC_PER_MSEC), dispatch_get_main_queue(), ^{
        NSWindow *sheet = window.attachedSheet;
        if ([sheet isKindOfClass:NSSavePanel.class] && [sheet.title isEqualToString:title]) {
            [(NSSavePanel *)sheet cancel:nil];
        } else if (attempts > 1 && window.isVisible) {
            cancel_file_sheet(window, title, attempts - 1);
        }
    });
}

void b3_acceptance_cancel_file_sheet(uintptr_t handle, int mode) {
    NSArray<NSString *> *titles = @[@"打开加密库", @"新建加密库（请选择新文件名）", @"选择 TOTP 二维码图片", @"选择新的输出文件", @"导出附件（明文保存）"];
    cancel_file_sheet((NSWindow *)handle, titles[(NSUInteger)mode], 60);
}

static atomic_bool file_press_attempted;
static atomic_bool file_button_observed;

static id copy_ax_attribute(AXUIElementRef element, CFStringRef attribute) {
    CFTypeRef value = NULL;
    AXUIElementCopyAttributeValue(element, attribute, &value);
    return [(id)value autorelease];
}

static AXUIElementRef find_sheet_button(AXUIElementRef element, NSString *label, BOOL inSheet, int depth) {
    if (depth <= 0) return NULL;
    NSString *role = copy_ax_attribute(element, kAXRoleAttribute);
    inSheet = inSheet || [role isEqualToString:(NSString *)kAXSheetRole];
    if (inSheet && [role isEqualToString:(NSString *)kAXButtonRole] &&
        [copy_ax_attribute(element, kAXTitleAttribute) isEqualToString:label]) {
        return element;
    }
    for (id child in copy_ax_attribute(element, kAXChildrenAttribute)) {
        AXUIElementRef button = find_sheet_button((AXUIElementRef)child, label, inSheet, depth - 1);
        if (button) return button;
    }
    return NULL;
}

static BOOL row_has_fixture(AXUIElementRef element, NSString *name, int depth) {
    if (depth <= 0) return NO;
    NSString *role = copy_ax_attribute(element, kAXRoleAttribute);
    if (([role isEqualToString:(NSString *)kAXTextFieldRole] || [role isEqualToString:(NSString *)kAXStaticTextRole]) &&
        [copy_ax_attribute(element, kAXValueAttribute) isEqual:name]) return YES;
    if ([copy_ax_attribute(element, kAXTitleAttribute) isEqual:name] ||
        [copy_ax_attribute(element, kAXDescriptionAttribute) isEqual:name]) return YES;
    for (id child in copy_ax_attribute(element, kAXChildrenAttribute)) {
        if (row_has_fixture((AXUIElementRef)child, name, depth - 1)) return YES;
    }
    return NO;
}

static BOOL select_fixture(AXUIElementRef element, NSString *name, int depth) {
    if (depth <= 0) return NO;
    for (id row in copy_ax_attribute(element, kAXRowsAttribute)) {
        if (!row_has_fixture((AXUIElementRef)row, name, 4)) continue;
        AXUIElementSetAttributeValue((AXUIElementRef)row, kAXSelectedAttribute, kCFBooleanTrue);
        AXUIElementSetAttributeValue(element, kAXSelectedRowsAttribute, (CFArrayRef)@[row]);
        if ([copy_ax_attribute(element, kAXSelectedRowsAttribute) containsObject:row]) return YES;
    }
    for (id child in copy_ax_attribute(element, kAXChildrenAttribute)) {
        AXUIElementRef ref = (AXUIElementRef)child;
        NSString *role = copy_ax_attribute(ref, kAXRoleAttribute);
        if (([role isEqualToString:(NSString *)kAXRowRole] ||
             [role isEqualToString:(NSString *)kAXCellRole] ||
             [role isEqualToString:(NSString *)kAXImageRole]) && row_has_fixture(ref, name, 4)) {
            AXUIElementSetAttributeValue(ref, kAXSelectedAttribute, kCFBooleanTrue);
            if ([copy_ax_attribute(ref, kAXSelectedAttribute) isEqual:@YES]) return YES;
            AXUIElementSetAttributeValue(element, kAXSelectedChildrenAttribute, (CFArrayRef)@[child]);
            if ([copy_ax_attribute(element, kAXSelectedChildrenAttribute) containsObject:child]) return YES;
        }
        if (select_fixture(ref, name, depth - 1)) return YES;
    }
    return NO;
}

int b3_acceptance_confirm_file(const char *button, const char *filename) {
    if (!AXIsProcessTrusted()) return 0;
    atomic_store(&file_press_attempted, false);
    atomic_store(&file_button_observed, false);
    @autoreleasepool {
        NSString *label = [NSString stringWithUTF8String:button];
        NSString *name = [NSString stringWithUTF8String:filename];
        // Query the current process from another thread so AppKit can serve
        // AX requests on its main thread, including the remote panel tree.
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            AXUIElementRef app = AXUIElementCreateApplication(getpid());
            AXUIElementSetMessagingTimeout(app, 0.5);
            for (int attempt = 0; attempt < 40; attempt++) {
                @autoreleasepool {
                    for (id window in copy_ax_attribute(app, kAXWindowsAttribute)) {
                        AXUIElementRef found = find_sheet_button((AXUIElementRef)window, label, NO, 10);
                        if (!found) continue;
                        atomic_store(&file_button_observed, true);
                        if (name.length && !select_fixture((AXUIElementRef)window, name, 10)) continue;
                        if (![copy_ax_attribute(found, kAXEnabledAttribute) boolValue]) continue;
                        // The remote service can dismiss the sheet before it
                        // replies. The Go check requires the real path callback.
                        atomic_store(&file_press_attempted, true);
                        AXUIElementPerformAction(found, kAXPressAction);
                        break;
                    }
                }
                if (atomic_load(&file_press_attempted)) break;
                usleep(100000);
            }
            CFRelease(app);
        });
    }
    return 1;
}

int b3_acceptance_file_button_observed(void) {
    return atomic_load(&file_button_observed);
}

int b3_acceptance_file_press_attempted(void) {
    return atomic_load(&file_press_attempted);
}

uint64_t b3_acceptance_peak_footprint(int pid) {
    struct rusage_info_v4 usage = {0};
    if (proc_pid_rusage(pid, RUSAGE_INFO_V4, (rusage_info_t *)&usage) != 0) return 0;
    return usage.ri_lifetime_max_phys_footprint;
}

void b3_acceptance_post_workspace_sleep(void) {
    NSWorkspace *workspace = NSWorkspace.sharedWorkspace;
    [workspace.notificationCenter postNotificationName:NSWorkspaceWillSleepNotification object:workspace];
}

int b3_acceptance_capture_access(void) {
    return CGPreflightScreenCaptureAccess() ? 1 : 0;
}

int b3_acceptance_capture_input(int action, double x, double y) {
    @autoreleasepool {
        Class captureClass = NSClassFromString(@"B3CapturePanel");
        if (!captureClass) return 0;
        NSPoint point = NSMakePoint(x, y);
        for (NSWindow *window in NSApp.windows) {
            if (![window isKindOfClass:captureClass] || !window.isVisible ||
                !NSPointInRect(point, window.frame)) continue;
            if (action == 0) return 1;
            if (action == 4) {
                send_key(window, @"\033", 53, 0);
                return 1;
            }
            NSEventType type = action == 1 ? NSEventTypeLeftMouseDown :
                action == 2 ? NSEventTypeLeftMouseDragged : NSEventTypeLeftMouseUp;
            NSEvent *event = [NSEvent mouseEventWithType:type location:[window convertPointFromScreen:point]
                                          modifierFlags:0 timestamp:NSProcessInfo.processInfo.systemUptime
                                           windowNumber:window.windowNumber context:nil
                                             eventNumber:0 clickCount:1 pressure:1];
            [window sendEvent:event];
            return 1;
        }
    }
    return 0;
}

void b3_acceptance_request_capture_access(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        CGRequestScreenCaptureAccess();
    });
}

static atomic_bool tray_menu_observed;

int b3_acceptance_tray_menu_observed(void) {
    return atomic_load(&tray_menu_observed);
}

static int post_tray_mouse(CGPoint location, CGEventType type) {
    CGEventRef event = CGEventCreateMouseEvent(NULL, type, location, kCGMouseButtonLeft);
    if (!event) return 0;
    CGEventSetIntegerValueField(event, kCGMouseEventClickState, 1);
    CGEventPost(kCGHIDEventTap, event);
    CFRelease(event);
    return 1;
}

static void send_tray_menu_key(CGKeyCode key) {
    for (int down = 1; down >= 0; down--) {
        CGEventRef event = CGEventCreateKeyboardEvent(NULL, key, down);
        if (!event) continue;
        CGEventPost(kCGHIDEventTap, event);
        CFRelease(event);
    }
}

int b3_acceptance_tray_generator(uintptr_t handle, double x, double y) {
    if (!CGPreflightPostEventAccess()) return -1;
    atomic_store(&tray_menu_observed, false);
    @autoreleasepool {
        NSStatusItem *item = (NSStatusItem *)handle;
        NSMenu *statusMenu = item.menu;
        if (!statusMenu || [statusMenu indexOfItemWithTitle:@"密码生成器"] < 0) return 0;
        __block id token = nil;
        token = [NSNotificationCenter.defaultCenter addObserverForName:NSMenuDidBeginTrackingNotification
                                      object:nil queue:nil usingBlock:^(NSNotification *event) {
            NSMenu *menu = event.object;
            if (menu != statusMenu) return;
            atomic_store(&tray_menu_observed, true);
            [NSNotificationCenter.defaultCenter removeObserver:token];
            token = nil;
            // Use ordinary menu navigation so AppKit both dispatches the
            // selected action and dismisses its menu in the normal order.
            // Calling performAction and cancelTracking separately can leave
            // the status item highlighted after its first invocation.
            dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 150 * NSEC_PER_MSEC),
                           dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                send_tray_menu_key(125); // Down to the generator item.
                usleep(80000);
                send_tray_menu_key(36);  // Return to select and dismiss.
            });
        }];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
            if (token) [NSNotificationCenter.defaultCenter removeObserver:token];
            token = nil;
        });
        CGPoint location = CGPointMake(x, y);
        NSStatusBarButton *button = item.button;
        if (button.window && !button.hidden && item.visible) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [button performClick:nil];
            });
            return 2;
        }
        if (!post_tray_mouse(location, kCGEventLeftMouseDown)) return 0;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 85 * NSEC_PER_MSEC),
                       dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            post_tray_mouse(location, kCGEventLeftMouseUp);
        });
        return 1;
    }
}

void b3_acceptance_request_input_access(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        CGRequestPostEventAccess();
    });
}

// Native keyboard acceptance. Send the key to the currently focused responder,
// including MyGo's regular focus traversal, without setting accessibility focus.
void b3_acceptance_keyboard_action(uintptr_t handle, int action) {
    NSWindow *window = (NSWindow *)handle;
    if (action == 0) send_key(window, @" ", 49, 0);
    if (action == 1) send_key(window, @"\r", 36, 0);
    if (action == 2) send_key(window, @"s", 1, NSEventModifierFlagCommand);
}

int b3_acceptance_keyboard_cancel_picker(uintptr_t handle) {
    NSWindow *sheet = ((NSWindow *)handle).attachedSheet;
    if (!sheet || ![sheet isKindOfClass:NSSavePanel.class]) return 0;
    // Open/Save panels are hosted in a separate system process. Dispatch
    // Escape through WindowServer, which targets the active native sheet.
    if (!CGPreflightPostEventAccess() || !sheet.visible) return 0;
    if (!NSApp.active) {
        if (@available(macOS 14.0,*)) [NSApp activate]; else [NSApp activateIgnoringOtherApps:YES];
        return 0;
    }
    if (!sheet.keyWindow) [sheet makeKeyWindow];
    for (int down = 1; down >= 0; down--) {
        CGEventRef event = CGEventCreateKeyboardEvent(NULL, 53, down);
        if (!event) return 0;
        CGEventPost(kCGHIDEventTap, event);
        CFRelease(event);
    }
    return 1;
}
