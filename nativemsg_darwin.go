//go:build darwin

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

// installNativeMessagingHost writes the per-user Native Messaging launcher and
// registers Chromium and Firefox manifests under ~/Library/Application Support
// (no administrator privileges required).
func installNativeMessagingHost(exePath, configDir string, allowedChromiumOrigins, allowedFirefoxIDs []string) error {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	return installNativeMessagingHostInHome(homeDir, exePath, configDir, allowedChromiumOrigins, allowedFirefoxIDs)
}

func installNativeMessagingHostInHome(homeDir, exePath, configDir string, allowedChromiumOrigins, allowedFirefoxIDs []string) error {
	if homeDir == "" || !filepath.IsAbs(homeDir) {
		return errors.New("invalid home directory")
	}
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
	if err := os.WriteFile(filepath.Join(configDir, nativemsg.HostName+".firefox.json"), firefoxJSON, 0o600); err != nil {
		return err
	}

	appSupport := filepath.Join(homeDir, "Library", "Application Support")
	targets := []struct {
		dir  string
		data []byte
	}{
		{filepath.Join(appSupport, "Google", "Chrome", "NativeMessagingHosts"), chromiumJSON},
		{filepath.Join(appSupport, "Microsoft Edge", "NativeMessagingHosts"), chromiumJSON},
		{filepath.Join(appSupport, "Chromium", "NativeMessagingHosts"), chromiumJSON},
		{filepath.Join(appSupport, "Mozilla", "NativeMessagingHosts"), firefoxJSON},
	}
	for _, target := range targets {
		if err := os.MkdirAll(target.dir, 0o700); err != nil {
			return err
		}
		manifestPath := filepath.Join(target.dir, nativemsg.HostName+".json")
		if err := os.WriteFile(manifestPath, target.data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
