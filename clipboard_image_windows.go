//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"unsafe"
)

var (
	procImgGetClipboardData    = user32Clip.NewProc("GetClipboardData")
	procImgIsClipboardFmtAvail = user32Clip.NewProc("IsClipboardFormatAvailable")
)

const cfDIB = 8

// readClipboardImage reads a Windows CF_DIB clipboard image and returns a complete BMP file payload.
func readClipboardImage() ([]byte, error) {
	avail, _, _ := procImgIsClipboardFmtAvail.Call(cfDIB)
	if avail == 0 {
		return nil, errors.New("剪贴板中没有可识别的图片")
	}
	r1, _, _ := procOpenClipboard.Call(0)
	if r1 == 0 {
		return nil, errors.New("剪贴板正忙，请稍后重试")
	}
	defer procCloseClipboard.Call()
	hMem, _, _ := procImgGetClipboardData.Call(cfDIB)
	if hMem == 0 {
		return nil, errors.New("无法读取剪贴板图片")
	}
	size, _, _ := procGlobalSize.Call(hMem)
	if size < 40 || size > 16<<20 {
		return nil, errors.New("剪贴板图片大小无效或超过 16 MiB")
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return nil, errors.New("无法锁定剪贴板图像内存")
	}
	defer procGlobalUnlock.Call(hMem)

	dib := unsafe.Slice((*byte)(unsafe.Pointer(ptr)), int(size))
	return clipboardDIBToBMP(dib)
}

func clipboardDIBToBMP(dib []byte) ([]byte, error) {
	size := len(dib)
	if size < 40 || size > 16<<20 {
		return nil, errors.New("剪贴板图片大小无效或超过 16 MiB")
	}
	headerSize := uint64(binary.LittleEndian.Uint32(dib[0:4]))
	if headerSize < 40 || headerSize > uint64(size) {
		return nil, errors.New("剪贴板 DIB 头格式不支持")
	}
	bitCount := binary.LittleEndian.Uint16(dib[14:16])
	if bitCount == 0 {
		return nil, errors.New("剪贴板图像位深无效")
	}
	compression := binary.LittleEndian.Uint32(dib[16:20])
	clrUsed := uint64(binary.LittleEndian.Uint32(dib[32:36]))
	var extraBytes uint64
	if compression == 3 && headerSize == 40 {
		extraBytes += 12
	}
	if clrUsed > 0 {
		if clrUsed > 256 {
			return nil, errors.New("剪贴板调色板大小超出范围")
		}
		extraBytes += clrUsed * 4
	} else if bitCount == 1 || bitCount == 4 || bitCount == 8 {
		extraBytes += (uint64(1) << bitCount) * 4
	}
	pixelOffset := 14 + headerSize + extraBytes
	if pixelOffset > 14+uint64(size) || pixelOffset > 0xFFFFFFFF {
		return nil, errors.New("剪贴板图像偏移无效")
	}

	out := make([]byte, 14+len(dib))
	out[0], out[1] = 'B', 'M'
	binary.LittleEndian.PutUint32(out[2:6], uint32(len(out)))
	binary.LittleEndian.PutUint32(out[10:14], uint32(pixelOffset))
	copy(out[14:], dib)
	return out, nil
}
