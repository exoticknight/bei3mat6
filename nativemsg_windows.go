//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"bei3mat6.mygo/internal/nativemsg"
	"golang.org/x/sys/windows/registry"
)

const (
	// Valid 32-char Chromium [a-p] extension ID placeholder; replace with published ID at install time.
	defaultChromiumExtensionOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/"
	defaultFirefoxExtensionID      = "bei3mat6-extension@bei3mat6.invalid"
)

func validateLauncherExePath(exePath string) error {
	if exePath == "" || !filepath.IsAbs(exePath) {
		return errors.New("native messaging executable path must be absolute")
	}
	if strings.ContainsAny(exePath, "\r\n\x00\"%&|<>^!") {
		return errors.New("native messaging executable path contains forbidden characters")
	}
	return nil
}

// installNativeMessagingHost writes per-user Native Messaging manifests and registers
// them in HKCU for Chrome, Edge, and Firefox (no administrator privileges required).
func installNativeMessagingHost(exePath, configDir string, allowedChromiumOrigins, allowedFirefoxIDs []string) error {
	if err := validateLauncherExePath(exePath); err != nil {
		return err
	}
	if configDir == "" {
		return errors.New("missing config directory")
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
	// Do not forward %* to cmd.exe to avoid batch metacharacter expansion.
	launcherPath := filepath.Join(configDir, "bei3mat6-native-host.cmd")
	launcherBody := fmt.Sprintf("@echo off\r\n\"%s\" --native-messaging\r\n", exePath)
	if err := os.WriteFile(launcherPath, []byte(launcherBody), 0o600); err != nil {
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
	chromiumManifestPath := filepath.Join(configDir, nativemsg.HostName+".chromium.json")
	firefoxManifestPath := filepath.Join(configDir, nativemsg.HostName+".firefox.json")
	if err := os.WriteFile(chromiumManifestPath, chromiumJSON, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(firefoxManifestPath, firefoxJSON, 0o600); err != nil {
		return err
	}
	regTargets := []struct {
		keyPath      string
		manifestPath string
	}{
		{`Software\Google\Chrome\NativeMessagingHosts\` + nativemsg.HostName, chromiumManifestPath},
		{`Software\Microsoft\Edge\NativeMessagingHosts\` + nativemsg.HostName, chromiumManifestPath},
		{`Software\Mozilla\NativeMessagingHosts\` + nativemsg.HostName, firefoxManifestPath},
	}
	for _, t := range regTargets {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, t.keyPath, registry.SET_VALUE)
		if err != nil {
			return err
		}
		err = k.SetStringValue("", t.manifestPath)
		closeErr := k.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}
