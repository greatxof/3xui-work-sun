//go:build linux

package trusttunnel

import "os/exec"

func defaultCmdRunner(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	return string(out), err
}

func SetupInboundNetwork(cfg NetworkConfig, run cmdRunner) error {
	if run == nil {
		run = defaultCmdRunner
	}
	return setupInboundNetworkWith(cfg, run, exec.LookPath)
}

func CleanupInboundNetwork(cfg NetworkConfig, run cmdRunner) {
	if run == nil {
		run = defaultCmdRunner
	}
	cleanupInboundNetworkWith(cfg, run, exec.LookPath)
}
