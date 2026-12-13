//go:build windows

package winsec

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	advapi32                        = windows.NewLazySystemDLL("advapi32.dll")
	procGetSecurityInfo             = advapi32.NewProc("GetSecurityInfo")
	procGetNamedSecurityInfo        = advapi32.NewProc("GetNamedSecurityInfoW")
	procConvertStringSDToSDW        = advapi32.NewProc("ConvertStringSecurityDescriptorToSecurityDescriptorW")
	sdRevision               uint32 = 1 // SDDL_REVISION_1
)

// GetSecurityInfo returns the self-relative security descriptor of a handle,
// copied to the Go heap.
func GetSecurityInfo(h windows.Handle, objectType windows.SE_OBJECT_TYPE, info windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
	var winSD *windows.SECURITY_DESCRIPTOR
	r, _, _ := syscall.SyscallN(procGetSecurityInfo.Addr(), uintptr(h), uintptr(objectType), uintptr(info),
		0, 0, 0, 0, uintptr(unsafe.Pointer(&winSD)))
	if uint32(r) != 0 { // a DWORD: the upper half of the register is undefined
		return nil, syscall.Errno(uint32(r))
	}
	return takeSD(winSD), nil
}

// GetNamedSecurityInfo returns the self-relative security descriptor of a named
// object, copied to the Go heap. As in x/sys, the descriptor is nil with a nil
// error when the object has none.
func GetNamedSecurityInfo(name string, objectType windows.SE_OBJECT_TYPE, info windows.SECURITY_INFORMATION) (*windows.SECURITY_DESCRIPTOR, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	var winSD *windows.SECURITY_DESCRIPTOR
	r, _, _ := syscall.SyscallN(procGetNamedSecurityInfo.Addr(), uintptr(unsafe.Pointer(p)), uintptr(objectType), uintptr(info),
		0, 0, 0, 0, uintptr(unsafe.Pointer(&winSD)))
	if uint32(r) != 0 { // a DWORD: the upper half of the register is undefined
		return nil, syscall.Errno(uint32(r))
	}
	if winSD == nil {
		return nil, nil
	}
	return takeSD(winSD), nil
}

// SecurityDescriptorFromString converts an SDDL string into a self-relative
// security descriptor on the Go heap.
func SecurityDescriptorFromString(sddl string) (*windows.SECURITY_DESCRIPTOR, error) {
	p, err := syscall.UTF16PtrFromString(sddl)
	if err != nil {
		return nil, err
	}
	var winSD *windows.SECURITY_DESCRIPTOR
	r, _, e := syscall.SyscallN(procConvertStringSDToSDW.Addr(), uintptr(unsafe.Pointer(p)), uintptr(sdRevision),
		uintptr(unsafe.Pointer(&winSD)), 0)
	if r == 0 {
		if e == 0 {
			e = syscall.EINVAL
		}
		return nil, e
	}
	return takeSD(winSD), nil
}

// takeSD copies a descriptor Windows allocated and frees the original.
func takeSD(winSD *windows.SECURITY_DESCRIPTOR) *windows.SECURITY_DESCRIPTOR {
	defer func() { _, _ = windows.LocalFree(windows.Handle(unsafe.Pointer(winSD))) }()
	return copySelfRelative(winSD)
}

// copySelfRelative copies exactly the descriptor's own length into a
// pointer-aligned Go buffer. x/sys copies at least sizeof(SECURITY_DESCRIPTOR)
// (40 bytes on 64-bit) from the Windows buffer, but a short descriptor, such
// as an owner-only one at 32 bytes, is allocated smaller, so that copy reads
// past the allocation and can fault. The buffer here is padded with zeros to
// the struct size instead, so callers may still treat it as the Go struct.
func copySelfRelative(sd *windows.SECURITY_DESCRIPTOR) *windows.SECURITY_DESCRIPTOR {
	const minLen = int(unsafe.Sizeof(windows.SECURITY_DESCRIPTOR{}))
	const psize = int(unsafe.Sizeof(uintptr(0)))
	n := int(sd.Length())
	size := max(n, minLen)
	// Pointer-sized words keep the buffer aligned for the struct's pointers.
	alloc := make([]uintptr, (size+psize-1)/psize)
	dst := unsafe.Slice((*byte)(unsafe.Pointer(&alloc[0])), size)
	copy(dst[:n], unsafe.Slice((*byte)(unsafe.Pointer(sd)), n))
	return (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&dst[0]))
}
