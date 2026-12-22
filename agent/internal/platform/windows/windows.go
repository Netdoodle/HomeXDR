//go:build windows

// Package windows is the Windows platform.
package windows

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/Netdoodle/homexdr/agent/internal/platform"
	"github.com/Netdoodle/homexdr/shared/api"
	"github.com/Netdoodle/homexdr/shared/event"
	"golang.org/x/sys/windows"
)

// Platform implements platform.Platform for Windows.
type Platform struct{}

// New returns the Windows platform.
func New() *Platform { return &Platform{} }

// Name returns "windows".
func (*Platform) Name() string { return event.PlatformWindows }

// Paths returns default locations.
func (*Platform) Paths() platform.Paths {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return platform.Paths{
		ConfigFile: pd + `\HomeXDR\agent.json`,
		DataDir:    pd + `\HomeXDR\data`,
		FIMDefaults: []string{
			`C:\Windows\System32\drivers\etc`,
			`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`,
		},
		FileDefaults: []string{`C:\Users`, `C:\ProgramData`, `C:\Windows\Temp`},
	}
}

// HostInfo returns host details.
func (*Platform) HostInfo(context.Context) api.HostInfo {
	h, _ := os.Hostname()
	info := api.HostInfo{Hostname: h, OS: event.OS{Platform: event.PlatformWindows, Family: "windows"}, Arch: runtime.GOARCH, CPUs: runtime.NumCPU()}
	v := windows.RtlGetVersion()
	info.OS.Version = fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	collectDirectoryRoles(&info)
	return info
}

// Sensors returns the Windows sensors for the enabled kinds: process, the Sysmon
// telemetry sensors (network, file, registry, library; sysmonfeed.go), dns (Sysmon or
// the DNS-Client log; dnsclient.go) and eventlog. The core reports auth as unavailable (logons come through the eventlog
// sensor).
func (*Platform) Sensors(cfg api.SensorsConfig, env platform.Env) []platform.Sensor {
	var out []platform.Sensor
	if cfg.Process.Enabled {
		out = append(out, newProcessSensor(cfg.Process, env))
	}
	for _, k := range []struct {
		kind string
		on   bool
	}{
		{"network", cfg.Network.Enabled},
		{"file", cfg.File.Enabled},
		{"registry", cfg.Registry.Enabled},
		{"dns", cfg.DNS.Enabled},
		{"library", cfg.Library.Enabled},
	} {
		switch {
		case !k.on:
		case k.kind == "dns":
			out = append(out, newDNSSensor(env))
		default:
			out = append(out, newTelemetrySensor(k.kind, env))
		}
	}
	if cfg.EventLog.Enabled {
		out = append(out, newEventLogSensor(cfg.EventLog, cfg, env))
	}
	return out
}

// Responder returns the Windows responder: process termination and network isolation.
func (*Platform) Responder(env platform.Env) platform.Responder { return responder{env: env} }

// Collectors returns the Windows artifact collectors.
func (*Platform) Collectors(platform.Env) map[string]platform.Collector {
	return map[string]platform.Collector{}
}

// Service returns the Windows service integration.
func (*Platform) Service() platform.Service { return winService{} }
