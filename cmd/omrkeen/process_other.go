//go:build !linux

package main

import "os/exec"

// Development / UI tests only. Entware uses the Linux implementation.
func configureChild(cmd *exec.Cmd)             {}
func lockInstance(path string) (func(), error) { return func() {}, nil }
