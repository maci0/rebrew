//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

// shutdownSignals returns the signals that trigger graceful shutdown.
// SIGTERM and SIGINT stop serving. Owner.Close cancels active work and
// waits for workers and managed compiles.
func shutdownSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}

// notifyShutdown registers the shutdown signals on ch.
func notifyShutdown(ch chan<- os.Signal) {
	signal.Notify(ch, shutdownSignals()...)
}
