//nolint:gosec // G103, G115: every unsafe pointer and size here is a Windows Filtering Platform argument for a struct of this file.
package contained

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The loopback exemption of an AppContainer is not limited to a port. These
// filters limit what the container may connect to: everything is blocked
// except the forwarder's loopback ports.

var (
	fwpuclnt        = windows.NewLazySystemDLL("fwpuclnt.dll")
	fwpmEngineOpen  = fwpuclnt.NewProc("FwpmEngineOpen0")
	fwpmEngineClose = fwpuclnt.NewProc("FwpmEngineClose0")
	fwpmFilterAdd   = fwpuclnt.NewProc("FwpmFilterAdd0")
	fwpmFilterByID  = fwpuclnt.NewProc("FwpmFilterGetById0")
	fwpmFreeMemory  = fwpuclnt.NewProc("FwpmFreeMemory0")
	layerConnectV4  = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerConnectV6  = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	condPackageID   = windows.GUID{Data1: 0x71bc78fa, Data2: 0xf17c, Data3: 0x4997, Data4: [8]byte{0xa6, 0x02, 0x6a, 0xbb, 0x26, 0x1f, 0x35, 0x1c}}
	condRemoteAddr  = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	condRemotePort  = windows.GUID{Data1: 0xc35a604d, Data2: 0xd22b, Data3: 0x4e1a, Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b}}
)

const (
	rpcAuthnWinNT      = 10
	sessionDynamic     = 0x1
	dataUint8          = 1
	dataUint16         = 2
	dataUint32         = 3
	dataSID            = 13
	matchEqual         = 0
	actionBlock        = 0x1001
	actionPermit       = 0x1002
	loopbackV4         = 0x7f000001
	weightBlock        = 1
	weightPermit       = 10
	fwpmSessionMinimal = 72
)

// fwpValue is FWP_VALUE0 and FWP_CONDITION_VALUE0: a type and an 8-byte union.
type fwpValue struct {
	Type  uint32
	Value uint64
}

type fwpmCondition struct {
	Field     windows.GUID
	Match     uint32
	Condition fwpValue
}

type fwpmFilter struct {
	Key              windows.GUID
	Name             *uint16
	Description      *uint16
	Flags            uint32
	Provider         *windows.GUID
	ProviderDataSize uint32
	ProviderData     *byte
	Layer            windows.GUID
	SubLayer         windows.GUID
	Weight           fwpValue
	ConditionCount   uint32
	Conditions       *fwpmCondition
	ActionType       uint32
	ActionCallout    windows.GUID
	Context          [2]uint64
	Reserved         *windows.GUID
	ID               uint64
	EffectiveWeight  fwpValue
}

type fwpmSession struct {
	Key       windows.GUID
	Name      *uint16
	Descr     *uint16
	Flags     uint32
	WaitMsec  uint32
	ProcessID uint32
	SID       *windows.SID
	Username  *uint16
	Kernel    int32
}

// The structs must match the C layout the API reads.
var (
	_ [200]byte                = [unsafe.Sizeof(fwpmFilter{})]byte{}
	_ [40]byte                 = [unsafe.Sizeof(fwpmCondition{})]byte{}
	_ [fwpmSessionMinimal]byte = [unsafe.Sizeof(fwpmSession{})]byte{}
)

// restrictConnections blocks every connection of the AppContainer except those
// to 127.0.0.1 on the listed ports. The filters belong to a dynamic session, so
// the returned function, or the end of this process, removes them.
func restrictConnections(sid *windows.SID, ports []int) (func(), error) {
	session := &fwpmSession{Flags: sessionDynamic}
	var engine windows.Handle
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(session)
	pin.Pin(&engine)
	if r, _, _ := fwpmEngineOpen.Call(0, rpcAuthnWinNT, 0, uintptr(unsafe.Pointer(session)), uintptr(unsafe.Pointer(&engine))); r != 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0: error %#x", r)
	}
	closeEngine := func() { _, _, _ = fwpmEngineClose.Call(uintptr(engine)) }

	add := func(layer windows.GUID, weight uint8, action uint32, conds ...fwpmCondition) error {
		name, err := windows.UTF16PtrFromString("keylatch contained run")
		if err != nil {
			return err
		}
		f := &fwpmFilter{
			Name: name, Layer: layer, Weight: fwpValue{Type: dataUint8, Value: uint64(weight)},
			ConditionCount: uint32(len(conds)), ActionType: action,
		}
		if len(conds) > 0 {
			f.Conditions = &conds[0]
		}
		var id uint64
		var p runtime.Pinner
		defer p.Unpin()
		p.Pin(f)
		p.Pin(name)
		p.Pin(&id)
		if len(conds) > 0 {
			p.Pin(&conds[0])
		}
		r, _, _ := fwpmFilterAdd.Call(uintptr(engine), uintptr(unsafe.Pointer(f)), 0, uintptr(unsafe.Pointer(&id)))
		runtime.KeepAlive(conds)
		runtime.KeepAlive(sid)
		if r != 0 {
			return fmt.Errorf("FwpmFilterAdd0: error %#x", r)
		}
		return verifyFilter(engine, id, f, conds, sid)
	}
	pkg := func() fwpmCondition {
		return fwpmCondition{Field: condPackageID, Match: matchEqual, Condition: fwpValue{Type: dataSID, Value: uint64(uintptr(unsafe.Pointer(sid)))}}
	}
	for _, layer := range []windows.GUID{layerConnectV4, layerConnectV6} {
		if err := add(layer, weightBlock, actionBlock, pkg()); err != nil {
			closeEngine()
			return nil, err
		}
	}
	for _, port := range ports {
		err := add(layerConnectV4, weightPermit, actionPermit, pkg(),
			fwpmCondition{Field: condRemoteAddr, Match: matchEqual, Condition: fwpValue{Type: dataUint32, Value: loopbackV4}},
			fwpmCondition{Field: condRemotePort, Match: matchEqual, Condition: fwpValue{Type: dataUint16, Value: uint64(port)}})
		if err != nil {
			closeEngine()
			return nil, err
		}
	}
	return closeEngine, nil
}

// verifyFilter reads a filter back from the engine and compares it with what
// was asked for. A struct layout that the engine reads differently would
// otherwise leave loopback open without any error.
func verifyFilter(engine windows.Handle, id uint64, want *fwpmFilter, conds []fwpmCondition, sid *windows.SID) error {
	got := new(*fwpmFilter)
	var pin runtime.Pinner
	defer pin.Unpin()
	pin.Pin(got)
	if r, _, _ := fwpmFilterByID.Call(uintptr(engine), uintptr(id), uintptr(unsafe.Pointer(got))); r != 0 {
		return fmt.Errorf("FwpmFilterGetById0: error %#x", r)
	}
	defer fwpmFreeMemory.Call(uintptr(unsafe.Pointer(got))) //nolint:errcheck
	g := *got
	if g == nil {
		return fmt.Errorf("the filter engine returned no filter %d", id)
	}
	if g.Layer != want.Layer || g.ActionType != want.ActionType || g.ConditionCount != want.ConditionCount {
		return fmt.Errorf("the filter engine stored filter %d differently from the request: layer %v action %#x conditions %d", id, g.Layer, g.ActionType, g.ConditionCount)
	}
	if g.ConditionCount == 0 {
		return nil
	}
	for i, c := range unsafe.Slice(g.Conditions, g.ConditionCount) {
		w := conds[i]
		if c.Field != w.Field || c.Match != w.Match || c.Condition.Type != w.Condition.Type {
			return fmt.Errorf("the filter engine stored condition %d of filter %d differently from the request", i, id)
		}
		if c.Condition.Type == dataSID {
			// The engine keeps its own copy of the SID, so the value is compared, not the address.
			stored := *(**windows.SID)(unsafe.Pointer(&c.Condition.Value))
			if stored == nil || !stored.Equals(sid) {
				return fmt.Errorf("the filter engine stored another package for filter %d", id)
			}
			continue
		}
		if c.Condition.Value&conditionMask(c.Condition.Type) != w.Condition.Value {
			return fmt.Errorf("the filter engine stored condition %d of filter %d with value %#x, want %#x", i, id, c.Condition.Value, w.Condition.Value)
		}
	}
	return nil
}

// conditionMask keeps the bytes of the union that its type uses; the rest is not defined.
func conditionMask(dataType uint32) uint64 {
	switch dataType {
	case dataUint8:
		return 0xff
	case dataUint16:
		return 0xffff
	case dataUint32:
		return 0xffffffff
	}
	return ^uint64(0)
}
