package controllers

import (
	"context"
	"testing"
)

// Stage-2 controls for the controllers_test package.

// NewTestProgrammer is NewProgrammer for a test that owns the queue: it is shut down when the test ends.
func NewTestProgrammer(tb testing.TB, pe *PolicyEndpointsReconciler, cpe *ClusterPolicyEndpointsReconciler) *Programmer {
	p := newProgrammer(pe, cpe)
	tb.Cleanup(p.queue.ShutDown)
	return p
}

func (r *PolicyEndpointsReconciler) DrainProgramming(ctx context.Context) error {
	return r.drainProgramming(ctx)
}

func (r *ClusterPolicyEndpointsReconciler) DrainProgramming(ctx context.Context) error {
	return r.drainProgramming(ctx)
}
