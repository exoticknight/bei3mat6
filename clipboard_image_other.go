//go:build !windows && (!darwin || !cgo)

package main

import "errors"

func readClipboardImage() ([]byte, error) {
	return nil, errors.New("当前平台暂不支持从剪贴板读取图片，请使用本地图片文件导入")
}
