package hypervisor

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor/proxmoxtest"
	"github.com/gorilla/websocket"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

func echoes(t *testing.T, console *Console) {
	t.Helper()
	defer func() { _ = console.Conn.Close() }()
	if err := console.Conn.WriteMessage(websocket.BinaryMessage, []byte("RFB")); err != nil {
		t.Fatal(err)
	}
	if kind, b, err := console.Conn.ReadMessage(); err != nil || kind != websocket.BinaryMessage || string(b) != "RFB" {
		t.Fatalf("message = %d, %q, %v", kind, b, err)
	}
}

func TestProxmoxConsole(t *testing.T) {
	guests := proxmoxGuests()
	guests[102] = &proxmoxtest.Guest{Node: "pve1", Type: "qemu", Name: "off", Off: true}
	srv := proxmoxtest.New(t, guests)
	c, err := Connect(t.Context(), Config{Kind: KindProxmox, URL: srv.URL, Username: proxmoxtest.TokenID, Secret: proxmoxtest.Secret, Fingerprint: srv.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for ref, password := range map[string]string{"100": proxmoxtest.Password, "101": "PVEVNC:0"} {
		console, err := c.OpenConsole(t.Context(), ref)
		if err != nil {
			t.Fatal(err)
		}
		if console.Password != password {
			t.Errorf("password of %s = %q", ref, console.Password)
		}
		echoes(t, console)
	}
	if _, err := c.OpenConsole(t.Context(), "102"); !errors.Is(err, ErrVMOff) {
		t.Errorf("VM that is off: %v", err)
	}
	if _, err := c.OpenConsole(t.Context(), "555"); !errors.Is(err, ErrVMNotFound) {
		t.Errorf("missing VM: %v", err)
	}
}

type consoleVM struct {
	*simulator.VirtualMachine
	ticket types.VirtualMachineTicket
	fault  types.BaseMethodFault
}

func (vm *consoleVM) AcquireTicket(req *types.AcquireTicket) soap.HasFault {
	if vm.fault != nil {
		return &methods.AcquireTicketBody{Fault_: simulator.Fault("", vm.fault)}
	}
	if req.TicketType != "webmks" {
		return &methods.AcquireTicketBody{Fault_: simulator.Fault("", &types.InvalidArgument{})}
	}
	return &methods.AcquireTicketBody{Res: &types.AcquireTicketResponse{Returnval: vm.ticket}}
}

func TestVSphereConsole(t *testing.T) {
	esxi := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ticket/t1" {
			http.Error(w, "", http.StatusForbidden)
			return
		}
		upgrader := websocket.Upgrader{Subprotocols: []string{"binary"}}
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.Close() }()
		if kind, b, err := ws.ReadMessage(); err == nil {
			_ = ws.WriteMessage(kind, b)
		}
	}))
	defer esxi.Close()
	address, _ := url.Parse(esxi.URL)
	port, _ := strconv.Atoi(address.Port())
	sum := sha256.Sum256(esxi.Certificate().Raw)
	thumbprint := strings.ToUpper(hex.EncodeToString(sum[:]))

	model := simulator.VPX()
	if err := model.Create(); err != nil {
		t.Fatal(err)
	}
	defer model.Remove()
	model.Service.TLS = new(tls.Config)
	srv := model.Service.NewServer()
	defer srv.Close()
	vm := &consoleVM{VirtualMachine: model.Map().Any("VirtualMachine").(*simulator.VirtualMachine)}
	vm.ticket = types.VirtualMachineTicket{
		Ticket: "t1", Host: address.Hostname(), Port: int32(port),
		CertThumbprintList: []types.VirtualMachineCertThumbprint{{Thumbprint: thumbprint, HashAlgorithm: "sha256"}},
	}
	model.Map().Put(vm)

	password, _ := srv.URL.User.Password()
	pin := sha256.Sum256(srv.Certificate().Raw)
	c, err := Connect(t.Context(), Config{Kind: KindVSphere, URL: "https://" + srv.URL.Host, Username: srv.URL.User.Username(), Secret: password, Fingerprint: hex.EncodeToString(pin[:])})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	console, err := c.OpenConsole(t.Context(), vm.Self.Value)
	if err != nil {
		t.Fatal(err)
	}
	if console.Password != "" {
		t.Errorf("password = %q", console.Password)
	}
	echoes(t, console)

	vm.ticket.CertThumbprintList[0].Thumbprint = strings.Repeat("00", 32)
	if _, err := c.OpenConsole(t.Context(), vm.Self.Value); err == nil || !strings.Contains(err.Error(), "not the one that vSphere named") {
		t.Errorf("other certificate: %v", err)
	}
	vm.ticket.CertThumbprintList = nil
	var cert *CertificateError
	if _, err := c.OpenConsole(t.Context(), vm.Self.Value); !errors.As(err, &cert) {
		t.Errorf("certificate that is neither named nor valid: %v", err)
	}
	vm.fault = &types.InvalidPowerState{}
	if _, err := c.OpenConsole(t.Context(), vm.Self.Value); !errors.Is(err, ErrVMOff) {
		t.Errorf("VM that is off: %v", err)
	}
}
