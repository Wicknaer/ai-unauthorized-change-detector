//go:build !linux

package agent

// lowerThreadPriority is a no-op outside Linux; the scan runs at normal priority.
func lowerThreadPriority(int) error { return nil }
