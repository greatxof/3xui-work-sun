//go:build !linux

package openvpn

func SetupInboundNetwork(_ NetworkConfig, _ cmdRunner) error {
	return nil
}

func CleanupInboundNetwork(_ NetworkConfig, _ cmdRunner) {}
