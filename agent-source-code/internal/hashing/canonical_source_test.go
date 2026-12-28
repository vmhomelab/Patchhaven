package hashing

import (
	"testing"

	"patchmon-agent/pkg/models"
)

// Same value the server's TestCanonicalPackagesHashSource pins.
const sourceFixtureHash = "80fcff6938ada6ce8f97053299487e8bf4f86f12ac6fb145a81461c7a57d0af6"

func TestPackagesHashSource(t *testing.T) {
	got, err := PackagesHash([]models.Package{{Name: "libssl3", CurrentVersion: "3.0.15-1+b1", SourceName: "openssl", SourceVersion: "3.0.15-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if got != sourceFixtureHash {
		t.Fatalf("hash = %s, server pins %s", got, sourceFixtureHash)
	}
}
