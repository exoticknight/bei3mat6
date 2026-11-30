//go:build windows

package processhost

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

const parserMoniker = "Bei3mat6.NoKey.Parser.v2"
const attrSecurityCapabilities = 0x20009
const attrAllPackagesPolicy = 0x2000f
const attrChildPolicy = 0x2000e

type securityCapabilities struct {
	SID             *windows.SID
	Capabilities    *windows.SIDAndAttributes
	Count, Reserved uint32
}

func parserSID() (*windows.SID, error) {
	name, err := windows.UTF16PtrFromString(parserMoniker)
	if err != nil {
		return nil, err
	}
	var sid *windows.SID
	hr, _, _ := windows.NewLazySystemDLL("userenv.dll").NewProc("DeriveAppContainerSidFromAppContainerName").Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid)))
	if int32(hr) < 0 {
		return nil, fmt.Errorf("derive parser SID: HRESULT 0x%x", uint32(hr))
	}
	return sid, nil
}

// EnsureParserProfile creates the per-user AppContainer profile without
// modifying any executable file ACL. Safe when the application resides in a
// read-only program directory.
func EnsureParserProfile() (result error) {
	// The profile is per-user OS state, shared by installers and independent
	// test/application processes. Concurrent CreateAppContainerProfile calls on
	// this host produced KEY_DELETED/E_UNEXPECTED. Serialize preparation across
	// sessions, not whole worker lifetimes. Mutex ownership is thread-affine.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := privateDescriptor()
	if err != nil {
		return err
	}
	mutexName, err := windows.UTF16PtrFromString(`Global\Bei3mat6.Parser.Setup.` + user.User.Sid.String())
	if err != nil {
		return err
	}
	attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	mutex, err := windows.CreateMutex(&attrs, false, mutexName)
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	defer windows.CloseHandle(mutex)
	wait, err := windows.WaitForSingleObject(mutex, 30000)
	if err != nil {
		return err
	}
	if wait != windows.WAIT_OBJECT_0 && wait != windows.WAIT_ABANDONED {
		return fmt.Errorf("parser setup mutex wait: %d", wait)
	}
	defer func() { result = errors.Join(result, windows.ReleaseMutex(mutex)) }()
	name, err := windows.UTF16PtrFromString(parserMoniker)
	if err != nil {
		return err
	}
	var profileSID *windows.SID
	hr, _, _ := windows.NewLazySystemDLL("userenv.dll").NewProc("CreateAppContainerProfile").Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), 0, 0, uintptr(unsafe.Pointer(&profileSID)))
	if int32(hr) < 0 && uint32(hr) != 0x800700b7 {
		return fmt.Errorf("create parser profile: HRESULT 0x%x", uint32(hr))
	}
	if profileSID != nil {
		windows.FreeSid(profileSID)
	}
	return nil
}

// PrepareParser grants RX only to this parser package SID on this executable,
// preserving the existing DACL. No directory, vault, data or network permission
// is granted. Installers must do the equivalent on protected install locations.
func PrepareParser(exe string) (result error) {
	if !filepath.IsAbs(exe) {
		return ErrUnsupported
	}
	if err := EnsureParserProfile(); err != nil {
		return err
	}
	sid, err := parserSID()
	if err != nil {
		return err
	}
	defer windows.FreeSid(sid)
	sd, err := windows.GetNamedSecurityInfo(exe, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	old, _, err := sd.DACL()
	if err != nil {
		return err
	}
	entry := windows.EXPLICIT_ACCESS{AccessPermissions: windows.ACCESS_MASK(windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE), AccessMode: windows.GRANT_ACCESS, Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_UNKNOWN, TrusteeValue: windows.TrusteeValueFromSID(sid)}}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, old)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(exe, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func Start(exe string, sandbox bool, args ...string) (*Process, error) {
	return start(exe, sandbox, false, true, args...)
}

// StartNetworkProbe uses registryRead only to bootstrap Winsock in a non-secret
// diagnostic job. Production parsing remains a zero-capability LPAC.
func StartNetworkProbe(exe string, args ...string) (*Process, error) {
	return start(exe, true, true, true, args...)
}
func start(exe string, sandbox, networkProbe, lessPrivileged bool, args ...string) (*Process, error) {
	if !filepath.IsAbs(exe) {
		return nil, fmt.Errorf("absolute helper executable required")
	}
	info, err := os.Stat(exe)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("helper executable must be a regular file")
	}
	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		inR.Close()
		inW.Close()
		return nil, err
	}
	nul, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		inR.Close()
		inW.Close()
		outR.Close()
		outW.Close()
		return nil, err
	}
	success := false
	defer func() {
		inR.Close()
		outW.Close()
		nul.Close()
		if !success {
			inW.Close()
			outR.Close()
		}
	}()
	attrs, err := windows.NewProcThreadAttributeList(4)
	if err != nil {
		return nil, err
	}
	defer attrs.Delete()
	handles := []windows.Handle{windows.Handle(inR.Fd()), windows.Handle(outW.Fd()), windows.Handle(nul.Fd())}
	for _, h := range handles {
		if err = windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			return nil, err
		}
	}
	if err = attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return nil, err
	}
	var caps securityCapabilities
	var lpac uint32 = 1
	if !lessPrivileged {
		lpac = 0
	} // private counterfactual seam; production always true
	var childPolicy uint32 = 1 // PROCESS_CREATION_CHILD_PROCESS_RESTRICTED
	if sandbox {
		sid, err := parserSID()
		if err != nil {
			return nil, err
		}
		defer windows.FreeSid(sid)
		caps.SID = sid
		if networkProbe {
			list, cleanup, err := registryCapability()
			if err != nil {
				return nil, err
			}
			defer cleanup()
			caps.Capabilities = &list[0]
			caps.Count = 1
		}
		if err = attrs.Update(attrSecurityCapabilities, unsafe.Pointer(&caps), unsafe.Sizeof(caps)); err != nil {
			return nil, err
		}
		if err = attrs.Update(attrAllPackagesPolicy, unsafe.Pointer(&lpac), unsafe.Sizeof(lpac)); err != nil {
			return nil, err
		}
		if err = attrs.Update(attrChildPolicy, unsafe.Pointer(&childPolicy), unsafe.Sizeof(childPolicy)); err != nil {
			return nil, err
		}
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, err
	}
	defer func() {
		if !success {
			windows.CloseHandle(job)
		}
	}()
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
	limits.ProcessMemoryLimit = 1 << 30
	if sandbox {
		limits.ProcessMemoryLimit = 512 << 20
		limits.BasicLimitInformation.LimitFlags |= windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_PROCESS_TIME
		limits.BasicLimitInformation.ActiveProcessLimit = 1
		limits.BasicLimitInformation.PerProcessUserTimeLimit = 5 * 10000000
	}
	if _, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return nil, err
	}
	application, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return nil, err
	}
	command, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{exe}, args...)))
	if err != nil {
		return nil, err
	}
	cwd, err := windows.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return nil, err
	}
	// No PATH, proxy, WebView, Go settings, credentials, or user-supplied values.
	var env []string
	for _, name := range []string{"ALLUSERSPROFILE", "APPDATA", "LOCALAPPDATA", "ProgramData", "SystemDrive", "SystemRoot", "USERPROFILE", "WINDIR"} {
		if value := os.Getenv(name); value != "" {
			env = append(env, name+"="+value)
		}
	}
	block := utf16.Encode([]rune(strings.Join(env, "\x00") + "\x00\x00"))
	si := windows.StartupInfoEx{StartupInfo: windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfoEx{})), Flags: windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_HIDE, StdInput: handles[0], StdOutput: handles[1], StdErr: handles[2]}, ProcThreadAttributeList: attrs.List()}
	var pi windows.ProcessInformation
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW)
	if err = windows.CreateProcess(application, command, nil, nil, true, flags, &block[0], cwd, &si.StartupInfo, &pi); err != nil {
		return nil, fmt.Errorf("create isolated helper %q (sandbox=%t): %w", exe, sandbox, err)
	}
	defer windows.CloseHandle(pi.Thread)
	if sandbox {
		var token windows.Token
		if err = windows.OpenProcessToken(pi.Process, windows.TOKEN_QUERY, &token); err != nil {
			windows.TerminateProcess(pi.Process, 1)
			windows.CloseHandle(pi.Process)
			return nil, err
		}
		app, lpac, verifyErr := sandboxToken(token)
		if verifyErr == nil {
			var size uint32
			err := windows.GetTokenInformation(token, 30, nil, 0, &size)
			if err != windows.ERROR_INSUFFICIENT_BUFFER || size < 4 || size > 4096 {
				verifyErr = fmt.Errorf("unavailable capability inventory")
			} else {
				buf := make([]byte, size)
				if err = windows.GetTokenInformation(token, 30, &buf[0], size, &size); err != nil {
					verifyErr = err
				} else {
					expected := uint32(0)
					if networkProbe {
						expected = 1
					}
					if binary.LittleEndian.Uint32(buf) != expected {
						verifyErr = fmt.Errorf("unexpected parser capabilities")
					}
				}
			}
		}
		token.Close()
		if verifyErr != nil || app == 0 {
			windows.TerminateProcess(pi.Process, 1)
			windows.CloseHandle(pi.Process)
			return nil, fmt.Errorf("sandbox token app=%d lpac=%d: %v", app, lpac, verifyErr)
		}
		// Helpers share an installation package SID, not an authority to read
		// each other's jobs. Remove package access to process/thread objects and
		// use the same private default DACL for subsequently created objects.
		private, privateErr := privateDescriptor()
		if privateErr == nil {
			privateErr = protectKernel(pi.Process, private)
		}
		if privateErr == nil {
			privateErr = protectKernel(pi.Thread, private)
		}
		if privateErr == nil {
			var defaults windows.Token
			privateErr = windows.OpenProcessToken(pi.Process, windows.TOKEN_ADJUST_DEFAULT, &defaults)
			if privateErr == nil {
				acl, _, e := private.DACL()
				if e != nil {
					privateErr = e
				} else {
					value := struct{ ACL *windows.ACL }{acl}
					privateErr = windows.SetTokenInformation(defaults, windows.TokenDefaultDacl, (*byte)(unsafe.Pointer(&value)), uint32(unsafe.Sizeof(value)))
				}
				defaults.Close()
			}
		}
		if privateErr != nil {
			windows.TerminateProcess(pi.Process, 1)
			windows.CloseHandle(pi.Process)
			return nil, privateErr
		}
	}
	if err = windows.AssignProcessToJobObject(job, pi.Process); err != nil {
		windows.TerminateProcess(pi.Process, 1)
		windows.CloseHandle(pi.Process)
		return nil, err
	}
	var watch windows.Handle
	if err = windows.DuplicateHandle(windows.CurrentProcess(), pi.Process, windows.CurrentProcess(), &watch, windows.SYNCHRONIZE, false, 0); err != nil {
		windows.TerminateJobObject(job, 1)
		windows.CloseHandle(pi.Process)
		return nil, err
	}
	defer func() {
		if !success {
			windows.CloseHandle(watch)
		}
	}()
	if _, err = windows.ResumeThread(pi.Thread); err != nil {
		windows.TerminateJobObject(job, 1)
		windows.CloseHandle(pi.Process)
		return nil, err
	}
	runtime.KeepAlive(caps)
	runtime.KeepAlive(handles)
	runtime.KeepAlive(block)
	p := &Process{Input: inW, Output: outR, PID: pi.ProcessId, done: make(chan struct{})}
	var nativeMu sync.Mutex
	var joined bool
	var stopErr error
	var exitCode uint32 = 259
	p.DiskHandleAbsent = func(raw uint64) (bool, error) {
		nativeMu.Lock()
		defer nativeMu.Unlock()
		if joined {
			return false, os.ErrClosed
		}
		var duplicate windows.Handle
		err := windows.DuplicateHandle(pi.Process, windows.Handle(raw), windows.CurrentProcess(), &duplicate, 0, false, windows.DUPLICATE_SAME_ACCESS)
		if err == windows.ERROR_INVALID_HANDLE {
			return true, nil
		}
		if err != nil {
			return false, err
		}
		defer windows.CloseHandle(duplicate)
		kind, err := windows.GetFileType(duplicate)
		return kind != windows.FILE_TYPE_DISK, err
	}
	p.ExitCode = func() uint32 {
		nativeMu.Lock()
		defer nativeMu.Unlock()
		if joined {
			return exitCode
		}
		var code uint32
		windows.WaitForSingleObject(pi.Process, 1000)
		windows.GetExitCodeProcess(pi.Process, &code)
		return code
	}
	p.stop = func() error {
		nativeMu.Lock()
		defer nativeMu.Unlock()
		if joined {
			return stopErr
		}
		joined = true
		windows.TerminateJobObject(job, 1)
		var waitErr error
		if result, err := windows.WaitForSingleObject(pi.Process, 5000); err != nil {
			waitErr = err
		} else if result != windows.WAIT_OBJECT_0 {
			waitErr = fmt.Errorf("worker termination not confirmed")
		}
		type accounting struct {
			Times                                 [4]int64
			PageFaults, Total, Active, Terminated uint32
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			var info accounting
			var length uint32
			err := windows.QueryInformationJobObject(job, 1, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)), &length)
			if err != nil {
				waitErr = errors.Join(waitErr, err)
				break
			}
			if info.Active == 0 {
				break
			}
			if time.Now().After(deadline) {
				waitErr = errors.Join(waitErr, fmt.Errorf("helper job termination not confirmed"))
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		windows.GetExitCodeProcess(pi.Process, &exitCode)
		windows.CloseHandle(pi.Process)
		stopErr = errors.Join(waitErr, windows.CloseHandle(job))
		return stopErr
	}
	success = true
	go func() {
		windows.WaitForSingleObject(watch, windows.INFINITE)
		windows.CloseHandle(watch)
		p.signalDone()
		p.stop()
	}()
	return p, nil
}

func HardenVault() error {
	if err := windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32); err != nil {
		return err
	}
	windows.SetErrorMode(windows.SEM_FAILCRITICALERRORS | windows.SEM_NOGPFAULTERRORBOX | windows.SEM_NOOPENFILEERRORBOX)
	sd, err := hardenedProcessDescriptor()
	if err != nil {
		return err
	}
	return protectKernel(windows.CurrentProcess(), sd)
}

// hardenedProcessDescriptor tightens the current process DACL so ordinary
// same-user OpenProcess(PROCESS_VM_READ / PROCESS_VM_WRITE / PROCESS_DUP_HANDLE
// / PROCESS_CREATE_THREAD / PROCESS_ALL_ACCESS) calls fail with ACCESS_DENIED,
// while keeping SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE
// (0x00101001) for lifecycle management and preserving already-opened parent
// handles. Same-user object owner (WRITE_DAC) and administrator SeDebugPrivilege
// remain outside this OS boundary.
func hardenedProcessDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	packageSID, err := parserSID()
	if err != nil {
		return nil, err
	}
	defer windows.FreeSid(packageSID)
	return windows.SecurityDescriptorFromString("D:P(D;;GA;;;" + packageSID.String() + ")(D;;GA;;;S-1-15-2-2)(A;;0x00101001;;;" + u.User.Sid.String() + ")(A;;GA;;;SY)")
}

func privateDescriptor() (*windows.SECURITY_DESCRIPTOR, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	packageSID, err := parserSID()
	if err != nil {
		return nil, err
	}
	defer windows.FreeSid(packageSID)
	return windows.SecurityDescriptorFromString("D:P(D;;GA;;;" + packageSID.String() + ")(D;;GA;;;S-1-15-2-2)(A;;GA;;;" + u.User.Sid.String() + ")(A;;GA;;;SY)(A;;RC;;;OW)")
}
func protectKernel(h windows.Handle, sd *windows.SECURITY_DESCRIPTOR) error {
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}

func registryCapability() ([]windows.SIDAndAttributes, func(), error) {
	name, _ := windows.UTF16PtrFromString("registryRead")
	var groups, sids **windows.SID
	var ng, ns uint32
	r, _, err := windows.NewLazySystemDLL("kernelbase.dll").NewProc("DeriveCapabilitySidsFromName").Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&groups)), uintptr(unsafe.Pointer(&ng)), uintptr(unsafe.Pointer(&sids)), uintptr(unsafe.Pointer(&ns)))
	if r == 0 {
		return nil, nil, err
	}
	cleanup := func() {
		if groups != nil {
			for _, s := range unsafe.Slice(groups, int(ng)) {
				windows.LocalFree(windows.Handle(unsafe.Pointer(s)))
			}
			windows.LocalFree(windows.Handle(unsafe.Pointer(groups)))
		}
		if sids != nil {
			for _, s := range unsafe.Slice(sids, int(ns)) {
				windows.LocalFree(windows.Handle(unsafe.Pointer(s)))
			}
			windows.LocalFree(windows.Handle(unsafe.Pointer(sids)))
		}
	}
	if ns != 1 {
		cleanup()
		return nil, nil, ErrUnsupported
	}
	return []windows.SIDAndAttributes{{Sid: *sids, Attributes: windows.SE_GROUP_ENABLED}}, cleanup, nil
}
func IsSandboxed() bool {
	t, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	app, _, err := sandboxToken(t)
	return err == nil && app != 0
}
func sandboxToken(t windows.Token) (uint32, uint32, error) {
	var app, size uint32
	err := windows.GetTokenInformation(t, 29, (*byte)(unsafe.Pointer(&app)), 4, &size)
	return app, 0, err
}

// LPACWitness creates a non-secret ACL counterfactual: ordinary AppContainer
// receives FR through ALL APPLICATION PACKAGES; LPAC must not receive it.
func LPACWitness() (string, func(), error) {
	file, err := os.CreateTemp("", "bei3mat6-lpac-witness-")
	if err != nil {
		return "", nil, err
	}
	path := file.Name()
	file.Close()
	cleanup := func() { os.Remove(path) }
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		cleanup()
		return "", nil, err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FA;;;SY)(A;;FR;;;AC)")
	if err != nil {
		cleanup()
		return "", nil, err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		cleanup()
		return "", nil, err
	}
	if err = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}
