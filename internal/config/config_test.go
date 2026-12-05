package config

import (
	"os"
	"testing"
)

func TestAllowLegacyCryptoV1(t *testing.T) {
	t.Setenv("SEC_PASSWORD", "test-config-password")
	t.Setenv("BACKEND_URLS", "https://panel.example.com")

	const key = "ALLOW_LEGACY_CRYPTO_V1"
	for _, tc := range []struct {
		name  string
		value string
		unset bool
		want  bool
	}{
		{name: "unset", unset: true, want: true},
		{name: "empty", want: true},
		{name: "false", value: "false", want: false},
		{name: "zero", value: "0", want: false},
		{name: "true", value: "true", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(key, tc.value)
			if tc.unset {
				if err := os.Unsetenv(key); err != nil {
					t.Fatal(err)
				}
			}

			cfg, err := Load()
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			if cfg.AllowLegacyCryptoV1 != tc.want {
				t.Fatalf("AllowLegacyCryptoV1 = %t, want %t", cfg.AllowLegacyCryptoV1, tc.want)
			}
		})
	}
}

func TestCrispIOSSupportOptInDefaultsOff(t *testing.T) {
	t.Setenv("SEC_PASSWORD", "test-config-password")
	t.Setenv("BACKEND_URLS", "https://panel.example.com")
	t.Setenv("CRISP_IOS_SUPPORT_ENABLED", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.CrispIOSSupportEnabled {
		t.Fatal("CrispIOSSupportEnabled = true, want default false")
	}
}

func TestCrispIOSSupportOptInRequiresExplicitTrueValue(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  bool
	}{
		{name: "true", value: "true", want: true},
		{name: "on", value: "on", want: true},
		{name: "false", value: "false", want: false},
		{name: "invalid", value: "unexpected", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SEC_PASSWORD", "test-config-password")
			t.Setenv("BACKEND_URLS", "https://panel.example.com")
			t.Setenv("CRISP_IOS_SUPPORT_ENABLED", tc.value)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("load config: %v", err)
			}
			if cfg.CrispIOSSupportEnabled != tc.want {
				t.Fatalf("CrispIOSSupportEnabled = %t, want %t", cfg.CrispIOSSupportEnabled, tc.want)
			}
		})
	}
}
