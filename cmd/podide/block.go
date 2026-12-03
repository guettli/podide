package main

import (
	"net/url"

	"github.com/guettli/podide/internal/client"
)

// sshBlock builds the ssh config block for u with this binary and
// podide's key and certificate paths.
func sshBlock(u *url.URL, prefix, tokenFile string) (string, error) {
	self, err := client.SelfCommand()
	if err != nil {
		return "", err
	}
	keyFile, err := client.KeyFile()
	if err != nil {
		return "", err
	}
	certFile, err := client.CertFile(u)
	if err != nil {
		return "", err
	}
	return client.SSHBlock(client.BlockOptions{
		Command: self, Server: u.String(), Prefix: prefix, TokenFile: tokenFile,
		KeyFile: keyFile, CertFile: certFile,
	})
}
