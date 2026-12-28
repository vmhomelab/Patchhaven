package vmsnapshot

import (
	"context"
	"errors"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
)

// Console is the open screen of the VM a host runs in. Close it.
type Console struct {
	*hypervisor.Console
	VM           hypervisor.VM
	HypervisorID string
	client       hypervisor.Client
}

// Close ends the console and signs out from the hypervisor.
func (c *Console) Close() {
	_ = c.Conn.Close()
	c.client.Close()
}

// OpenConsole opens the screen of the VM that a host runs in. The error is meant for the user.
func (s *Service) OpenConsole(ctx context.Context, d *database.DB, hostID string) (*Console, error) {
	t, err := s.find(ctx, d, hostID)
	if err != nil {
		return nil, errors.New(*errorText(err))
	}
	console, err := t.client.OpenConsole(ctx, t.vm.Ref)
	if err != nil {
		t.client.Close()
		return nil, errors.New(*errorText(err))
	}
	return &Console{Console: console, VM: t.vm, HypervisorID: t.hypervisorID, client: t.client}, nil
}
