// Package oscfgx holds the OS-settings renderers that EasyCore-HA's oscfg does not have yet: the nftables firewall,
// the operator sysctl file, the swap file and storage growth plans, SSH access (sshd drop-in, users, authorized
// keys) and syslog shipping. They follow oscfg's rules: everything is a pure function (validate, render, plan), the
// caller writes the files as root, and the tests compare the output with golden files.
//
// The package is kept identical in EasyManager (internal/oscfgx) and the ePDG kit (mgmt/internal/oscfgx) until it
// moves into EasyCore-HA's oscfg with the next release; TestSameAsPeer-style drift is avoided by changing both.
package oscfgx

import "errors"

// Header is the first line of every rendered file.
const Header = "# Managed by Easy5GCore (oscfg). Changes made here are overwritten by the API.\n"

// File is one file to write. Path is absolute on the node.
type File struct {
	Path    string `json:"path"`
	Mode    uint32 `json:"mode"`
	Content string `json:"content"`
}

// Cmd is one command a plan runs (no shell: argv).
type Cmd struct {
	Argv []string `json:"argv"`
}

var errNoNewline = errors.New("must not contain a line break")
