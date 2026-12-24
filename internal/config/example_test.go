package config

import "testing"

func TestExampleLoads(t *testing.T) {
	c, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Instances[0].Port != 5432 || c.GroupRole("read", "orders") != "orders_read" || c.OIDC.UsernameClaim != "email" {
		t.Fatalf("%+v", c)
	}
}

func TestIssuerNeedsHTTPS(t *testing.T) {
	c, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for issuer, want := range map[string]string{
		"https://auth.example.com/": "",
		"http://127.0.0.1:5000":     "",
		"http://[::1]:5000":         "",
		"http://localhost:5000/":    "",
		"http://auth.example.com/":  "oidc.issuer: http://auth.example.com must use https",
		"http://LocalHost:5000/":    "",
		"https://:443":              "oidc.issuer: must be an https:// URL",
		"auth.example.com":          "oidc.issuer: must be an https:// URL",
		"":                          "oidc.issuer is required",
	} {
		c.OIDC.Issuer = issuer
		got := ""
		if err := c.Validate(); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("issuer %q: %q, want %q", issuer, got, want)
		}
	}
}
