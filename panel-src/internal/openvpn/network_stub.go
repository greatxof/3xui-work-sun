//go:build !linux

package openvpn

type cmdRunner func(name string, args ...string) (string, error)

func SetupInboundNetwork(inboundID, port int, subnet string, _ cmdRunner) error {
	return nil
}

func CleanupInboundNetwork(inboundID, port int, subnet string, _ cmdRunner) {}
