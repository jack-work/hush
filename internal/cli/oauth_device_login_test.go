package cli

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/jack-work/hush/device"
)

func TestDeviceLoginOpensOnlyASecurePage(t *testing.T) {
	raw, err := os.ReadFile("testdata/device_page.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Name     string `json:"name"`
		URI      string `json:"uri"`
		Complete string `json:"complete"`
		OK       bool   `json:"ok"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		t.Run(row.Name, func(t *testing.T) {
			if err := securePage(device.Prompt{URI: row.URI, URIComplete: row.Complete}); (err == nil) != row.OK {
				t.Fatalf("err = %v, want accepted %v", err, row.OK)
			}
		})
	}
}
