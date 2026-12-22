//go:build windows

package mount

import "unsafe"

func unsafePointerUint32(p *uint32) unsafe.Pointer { return unsafe.Pointer(p) }
