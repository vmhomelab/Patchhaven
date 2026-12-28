package vmsnapshot

import (
	"context"
	"errors"
	"fmt"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/PatchMon/PatchMon/server-source-code/internal/vnc"
	"github.com/jackc/pgx/v5"
)

var errNoConsoleSource = errors.New("there is no connection to Proxmox or vSphere yet. Add one under Patching > Snapshots, or enter the address of a VNC server under VNC settings")

// Console is the open screen of a host. Close it.
type Console struct {
	*hypervisor.Console
	// Source is the name of the VM or the address of the VNC server.
	Source string
	// HypervisorID is empty for a VNC server.
	HypervisorID string
	client       hypervisor.Client
}

// Close ends the console and signs out from the hypervisor.
func (c *Console) Close() {
	_ = c.Conn.Close()
	if c.client != nil {
		c.client.Close()
	}
}

// OpenConsole opens the screen of a host: from the VNC server that is saved for it, or else
// from the VM it runs in. The error is meant for the user.
func (s *Service) OpenConsole(ctx context.Context, d *database.DB, hostID string) (*Console, error) {
	console, err := s.openConsole(ctx, d, hostID)
	if errors.Is(err, errNoHypervisor) {
		err = errNoConsoleSource
	}
	if err != nil {
		return nil, errors.New(*errorText(err))
	}
	return console, nil
}

func (s *Service) openConsole(ctx context.Context, d *database.DB, hostID string) (*Console, error) {
	saved, err := d.Queries.GetHostVNC(ctx, hostID)
	if err == nil {
		return s.openVNC(ctx, saved)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	t, err := s.find(ctx, d, hostID)
	if err != nil {
		return nil, err
	}
	console, err := t.client.OpenConsole(ctx, t.vm.Ref)
	if err != nil {
		t.client.Close()
		return nil, err
	}
	return &Console{Console: console, Source: fmt.Sprintf("%s (%s)", t.vm.Name, t.vm.Ref), HypervisorID: t.hypervisorID, client: t.client}, nil
}

func (s *Service) openVNC(ctx context.Context, saved db.HostVnc) (*Console, error) {
	password := ""
	if saved.Password != "" {
		if s.enc == nil {
			return nil, errors.New("the server has no key to decrypt the VNC password")
		}
		var err error
		if password, err = s.enc.Decrypt(saved.Password); err != nil {
			return nil, errors.New("the VNC password could not be decrypted. Enter it again")
		}
	}
	conn, err := vnc.Dial(ctx, saved.Address, password)
	if err != nil {
		return nil, err
	}
	return &Console{Console: &hypervisor.Console{Conn: conn}, Source: saved.Address}, nil
}
