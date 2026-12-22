//go:build !linux && !windows

package singleton

func heldBy(string, int) bool { return false }
