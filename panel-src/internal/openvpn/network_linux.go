//go:build linux

package openvpn

import (
	"os"
	"os/exec"
)

func defaultCmdRunner(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func writeProcSysctl(path, value string) error {
	return os.WriteFile(path, []byte(value), 0o644)
}

func SetupInboundNetwork(cfg NetworkConfig, run cmdRunner) error {
	if run == nil {
		run = defaultCmdRunner
	}
	return setupInboundNetworkWith(cfg, run, exec.LookPath, writeProcSysctl)
}

func CleanupInboundNetwork(cfg NetworkConfig, run cmdRunner) {
	if run == nil {
		run = defaultCmdRunner
	}
	cleanupInboundNetworkWith(cfg, run, exec.LookPath)
}
