//go:build !windows && !darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"bei3mat6.mygo/internal/nativemsg"
)

const (
	defaultChromiumExtensionOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
	defaultFirefoxExtensionID      = "bei3mat6-extension@bei3mat6.invalid"
)

func installNativeMessagingHost(exePath, configDir string, allowedChromiumOrigins, allowedFirefoxIDs []string) error {
	if exePath == "" || configDir == "" || !filepath.IsAbs(exePath) || strings.ContainsAny(exePath, "\r\n\x00") {
		return errors.New("invalid native messaging path")
	}
	if len(allowedChromiumOrigins) == 0 {
		allowedChromiumOrigins = []string{defaultChromiumExtensionOrigin}
	}
	if len(allowedFirefoxIDs) == 0 {
		allowedFirefoxIDs = []string{defaultFirefoxExtensionID}
	}
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		return err
	}
	escaped := strings.ReplaceAll(exePath, "'", `'\''`)
	launcherPath := filepath.Join(configDir, "bei3mat6-native-host.sh")
	launcherBody := fmt.Sprintf("#!/bin/sh\nexec '%s' --native-messaging\n", escaped)
	if err := os.WriteFile(launcherPath, []byte(launcherBody), 0o700); err != nil {
		return err
	}
	chromiumJSON, err := nativemsg.BuildChromiumManifest(launcherPath, allowedChromiumOrigins)
	if err != nil {
		return err
	}
	firefoxJSON, err := nativemsg.BuildFirefoxManifest(launcherPath, allowedFirefoxIDs)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(configDir, nativemsg.HostName+".chromium.json"), chromiumJSON, 0o600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(configDir, nativemsg.HostName+".firefox.json"), firefoxJSON, 0o600)
}
