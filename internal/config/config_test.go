package config

import (
	"reflect"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Ports != "top1000" {
		t.Errorf("expected top1000, got %s", cfg.Ports)
	}
	if cfg.Profile != "full" {
		t.Errorf("expected full, got %s", cfg.Profile)
	}
	if cfg.Threads != 10 {
		t.Errorf("expected 10 threads, got %d", cfg.Threads)
	}
	if cfg.OutDir != "./output" {
		t.Errorf("expected ./output, got %s", cfg.OutDir)
	}
	if cfg.NVD.BaseURL != "https://services.nvd.nist.gov/rest/json/cves/2.0" {
		t.Errorf("unexpected NVD base URL: %s", cfg.NVD.BaseURL)
	}
	if cfg.EPSS.BaseURL != "https://api.first.org/data/v1/epss" {
		t.Errorf("unexpected EPSS base URL: %s", cfg.EPSS.BaseURL)
	}
}

func TestResolveModulesAll(t *testing.T) {
	mods := ResolveModules("all")
	all := AllModules()
	if !reflect.DeepEqual(mods, all) {
		t.Errorf("expected all modules, got %v", mods)
	}
}

func TestResolveModulesSingle(t *testing.T) {
	mods := ResolveModules("dns")
	if len(mods) != 1 || mods[0] != "dns" {
		t.Errorf("expected [dns], got %v", mods)
	}
}

func TestResolveModulesMultiple(t *testing.T) {
	mods := ResolveModules("dns,http,smb")
	expected := []string{"dns", "http", "smb"}
	if !reflect.DeepEqual(mods, expected) {
		t.Errorf("expected %v, got %v", expected, mods)
	}
}

func TestResolveModulesWithSpaces(t *testing.T) {
	mods := ResolveModules("dns, http, smb")
	expected := []string{"dns", " http", " smb"}
	if !reflect.DeepEqual(mods, expected) {
		t.Errorf("expected %v, got %v", expected, mods)
	}
}

func TestPortArgsTop100(t *testing.T) {
	args := PortArgs("top100", "")
	expected := []string{"--top-ports", "100"}
	if !reflect.DeepEqual(args, expected) {
		t.Errorf("expected %v, got %v", expected, args)
	}
}

func TestPortArgsTop1000(t *testing.T) {
	args := PortArgs("top1000", "")
	expected := []string{"--top-ports", "1000"}
	if !reflect.DeepEqual(args, expected) {
		t.Errorf("expected %v, got %v", expected, args)
	}
}

func TestPortArgsFull(t *testing.T) {
	args := PortArgs("full", "")
	expected := []string{"-p-"}
	if !reflect.DeepEqual(args, expected) {
		t.Errorf("expected %v, got %v", expected, args)
	}
}

func TestPortArgsCustom(t *testing.T) {
	args := PortArgs("custom", "1-8080")
	expected := []string{"-p", "1-8080"}
	if !reflect.DeepEqual(args, expected) {
		t.Errorf("expected %v, got %v", expected, args)
	}
}

func TestPortArgsCustomNoRange(t *testing.T) {
	args := PortArgs("custom", "")
	expected := []string{"--top-ports", "1000"}
	if !reflect.DeepEqual(args, expected) {
		t.Errorf("expected %v, got %v", expected, args)
	}
}

func TestPortArgsDefault(t *testing.T) {
	args := PortArgs("unknown", "")
	expected := []string{"--top-ports", "1000"}
	if !reflect.DeepEqual(args, expected) {
		t.Errorf("expected %v, got %v", expected, args)
	}
}

func TestProfileArgsQuick(t *testing.T) {
	args := ProfileArgs("quick")
	if args[0] != "-T4" {
		t.Errorf("expected -T4, got %s", args[0])
	}
}

func TestProfileArgsStealth(t *testing.T) {
	args := ProfileArgs("stealth")
	if args[0] != "-T1" {
		t.Errorf("expected -T1, got %s", args[0])
	}
}

func TestProfileArgsAggressive(t *testing.T) {
	args := ProfileArgs("aggressive")
	if args[0] != "-T5" {
		t.Errorf("expected -T5, got %s", args[0])
	}
}

func TestProfileArgsFull(t *testing.T) {
	args := ProfileArgs("full")
	if args[0] != "-T4" {
		t.Errorf("expected -T4, got %s", args[0])
	}
}

func TestProfileArgsDefault(t *testing.T) {
	args := ProfileArgs("unknown")
	if args[0] != "-T4" {
		t.Errorf("expected -T4, got %s", args[0])
	}
}

func TestAllModules(t *testing.T) {
	mods := AllModules()
	if len(mods) != 13 {
		t.Errorf("expected 13 modules, got %d", len(mods))
	}
}
