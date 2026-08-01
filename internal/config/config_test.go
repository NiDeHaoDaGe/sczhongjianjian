package config

import "testing"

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
