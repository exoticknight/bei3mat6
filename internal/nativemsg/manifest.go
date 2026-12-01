package nativemsg

import (
	"encoding/json/jsontext"
	json "encoding/json/v2"
)

type ChromiumManifest struct {
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	Path           string   `json:"path"`
	Type           string   `json:"type"`
	AllowedOrigins []string `json:"allowed_origins"`
}

type FirefoxManifest struct {
	Name              string   `json:"name"`
	Description       string   `json:"description"`
	Path              string   `json:"path"`
	Type              string   `json:"type"`
	AllowedExtensions []string `json:"allowed_extensions"`
}

func BuildChromiumManifest(hostBinaryPath string, allowedOrigins []string) ([]byte, error) {
	m := ChromiumManifest{
		Name:           HostName,
		Description:    "bei3mat6 Local Vault Native Messaging Host",
		Path:           hostBinaryPath,
		Type:           "stdio",
		AllowedOrigins: allowedOrigins,
	}
	return json.Marshal(m, jsontext.WithIndent("  "))
}

func BuildFirefoxManifest(hostBinaryPath string, allowedExtensions []string) ([]byte, error) {
	m := FirefoxManifest{
		Name:              HostName,
		Description:       "bei3mat6 Local Vault Native Messaging Host",
		Path:              hostBinaryPath,
		Type:              "stdio",
		AllowedExtensions: allowedExtensions,
	}
	return json.Marshal(m, jsontext.WithIndent("  "))
}
