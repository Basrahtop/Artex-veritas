package binforensics

import (
	"encoding/binary"
	"testing"
)

func TestInspectBytes_MachOUint64WraparoundDoesNotPanic(t *testing.T) {
	// Crafted 64-bit little-endian Mach-O where Section64 Offset=64 and
	// Size=0xFFFFFFFFFFFFFFC0. Previously uint64(64)+Size wrapped to 0 <= len(raw),
	// causing an unrecovered runtime slice-bounds panic [64:0].
	buf := make([]byte, 200)
	binary.LittleEndian.PutUint32(buf[0:4], 0xfeedfacf) // Magic64
	binary.LittleEndian.PutUint32(buf[4:8], 0x01000007) // CpuAmd64
	binary.LittleEndian.PutUint32(buf[8:12], 3)         // SubCpu
	binary.LittleEndian.PutUint32(buf[12:16], 2)        // TypeExec
	binary.LittleEndian.PutUint32(buf[16:20], 1)        // Ncmd = 1
	binary.LittleEndian.PutUint32(buf[20:24], 152)      // Cmdsz = 72 + 80

	seg := buf[32:104]
	binary.LittleEndian.PutUint32(seg[0:4], 0x19) // LC_SEGMENT_64
	binary.LittleEndian.PutUint32(seg[4:8], 152)  // cmdsize
	copy(seg[8:24], "__TEXT")
	binary.LittleEndian.PutUint64(seg[48:56], 200) // filesz
	binary.LittleEndian.PutUint32(seg[64:68], 1)   // nsects = 1

	sec := buf[104:184]
	copy(sec[0:16], "__text")
	copy(sec[16:32], "__TEXT")
	binary.LittleEndian.PutUint64(sec[40:48], 0xFFFFFFFFFFFFFFC0)
	binary.LittleEndian.PutUint32(sec[48:52], 64)

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("InspectBytes panicked on Mach-O uint64 wraparound: %v", r)
		}
	}()
	rep, err := InspectBytes("overflow.macho", buf)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rep.Format != "Mach-O" {
		t.Fatalf("expected Mach-O format, got %q", rep.Format)
	}
}
