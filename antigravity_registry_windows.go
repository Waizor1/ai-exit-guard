//go:build windows

package main

import (
	"strings"
	"syscall"
	"unsafe"
)

const (
	winKeyRead      = 0x20019
	winErrorNoMore  = syscall.Errno(259)
	winRegSz        = 1
	winRegExpandSz  = 2
)

// antigravityWinRegInstallDirs scans standard Windows Uninstall registry keys
// for Antigravity installations so non-default install folders are discovered.
func antigravityWinRegInstallDirs() []string {
	type rootSpec struct {
		hive syscall.Handle
		path string
	}
	specs := []rootSpec{
		{syscall.HKEY_CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{syscall.HKEY_LOCAL_MACHINE, `Software\Microsoft\Windows\CurrentVersion\Uninstall`},
		{syscall.HKEY_LOCAL_MACHINE, `Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall`},
	}
	var dirs []string
	for _, spec := range specs {
		subPtr, err := syscall.UTF16PtrFromString(spec.path)
		if err != nil {
			continue
		}
		var parent syscall.Handle
		if err := syscall.RegOpenKeyEx(spec.hive, subPtr, 0, winKeyRead, &parent); err != nil {
			continue
		}
		for idx := uint32(0); ; idx++ {
			nameBuf := make([]uint16, 256)
			nameLen := uint32(len(nameBuf))
			err := syscall.RegEnumKeyEx(parent, idx, &nameBuf[0], &nameLen, nil, nil, nil, nil)
			if err == winErrorNoMore {
				break
			}
			if err != nil {
				continue
			}
			subName := syscall.UTF16ToString(nameBuf[:nameLen])
			entryPtr, err := syscall.UTF16PtrFromString(subName)
			if err != nil {
				continue
			}
			var entry syscall.Handle
			if err := syscall.RegOpenKeyEx(parent, entryPtr, 0, winKeyRead, &entry); err != nil {
				continue
			}
			displayName := regReadStringValue(entry, "DisplayName")
			if strings.Contains(strings.ToLower(displayName), "antigravity") {
				if loc := strings.TrimSpace(regReadStringValue(entry, "InstallLocation")); loc != "" {
					dirs = append(dirs, loc)
				}
			}
			_ = syscall.RegCloseKey(entry)
		}
		_ = syscall.RegCloseKey(parent)
	}
	return dirs
}

func regReadStringValue(key syscall.Handle, name string) string {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return ""
	}
	var valType uint32
	var size uint32
	if err := syscall.RegQueryValueEx(key, namePtr, nil, &valType, nil, &size); err != nil {
		return ""
	}
	if (valType != winRegSz && valType != winRegExpandSz) || size == 0 || size > 65536 {
		return ""
	}
	buf := make([]uint16, (size+1)/2)
	if err := syscall.RegQueryValueEx(key, namePtr, nil, &valType, (*byte)(unsafe.Pointer(&buf[0])), &size); err != nil {
		return ""
	}
	return syscall.UTF16ToString(buf)
}
