package hypervisor

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/vmware/govmomi/fault"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/property"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

var vmProperties = []string{"name", "config.template", "config.hardware.device"}

type vsphere struct {
	client  *vim25.Client
	session *session.Manager
	// guarded reaches the ESXi servers for consoles.
	guarded *http.Transport
}

func newVSphere(ctx context.Context, cfg Config, u *url.URL) (*vsphere, error) {
	sdk := *u
	sdk.Path = "/sdk"
	soapClient := soap.NewClient(&sdk, false)
	guarded := newHTTPClient(cfg, u.Hostname())
	soapClient.Timeout = guarded.Timeout
	soapClient.CheckRedirect = guarded.CheckRedirect
	source, target := guarded.Transport.(*http.Transport), soapClient.DefaultTransport()
	target.DialTLSContext = nil
	target.DialContext, target.TLSClientConfig = source.DialContext, source.TLSClientConfig

	client, err := vim25.NewClient(ctx, soapClient)
	if err != nil {
		return nil, vsphereError(err)
	}
	v := &vsphere{client: client, session: session.NewManager(client), guarded: source}
	if err := v.session.Login(ctx, url.UserPassword(cfg.Username, cfg.Secret)); err != nil {
		return nil, vsphereError(err)
	}
	return v, nil
}

func (v *vsphere) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = v.session.Logout(ctx)
	v.client.CloseIdleConnections()
}

func vsphereError(err error) error {
	switch {
	case err == nil:
		return nil
	case fault.Is(err, &types.InvalidLogin{}):
		return errors.New("vSphere refused the user name or password") //nolint:staticcheck // a name
	case fault.Is(err, &types.ManagedObjectNotFound{}):
		return ErrVMNotFound
	case fault.Is(err, &types.TaskInProgress{}):
		return ErrBusy
	case fault.Is(err, &types.InvalidPowerState{}):
		return ErrVMOff
	case fault.Is(err, &types.NoPermission{}):
		return errors.New("the vSphere account lacks a privilege for this operation")
	case fault.Is(err, &types.RestrictedVersion{}):
		return errors.New("the license of this ESXi server does not allow this through its API")
	}
	return err
}

func (v *vsphere) ref(id string) types.ManagedObjectReference {
	return types.ManagedObjectReference{Type: "VirtualMachine", Value: id}
}

func toVM(m mo.VirtualMachine) VM {
	vm := VM{Ref: m.Self.Value, Name: m.Name}
	if m.Config == nil {
		return vm
	}
	for _, device := range m.Config.Hardware.Device {
		if nic, ok := device.(types.BaseVirtualEthernetCard); ok {
			vm.MACs = append(vm.MACs, nic.GetVirtualEthernetCard().MacAddress)
		}
	}
	return vm
}

func (v *vsphere) ListVMs(ctx context.Context) ([]VM, error) {
	container, err := view.NewManager(v.client).CreateContainerView(ctx, v.client.ServiceContent.RootFolder, []string{"VirtualMachine"}, true)
	if err != nil {
		return nil, vsphereError(err)
	}
	defer func() { _ = container.Destroy(context.WithoutCancel(ctx)) }()
	var found []mo.VirtualMachine
	if err := container.Retrieve(ctx, []string{"VirtualMachine"}, vmProperties, &found); err != nil {
		return nil, vsphereError(err)
	}
	vms := make([]VM, 0, len(found))
	for _, m := range found {
		if m.Config == nil || !m.Config.Template {
			vms = append(vms, toVM(m))
		}
	}
	return vms, nil
}

func (v *vsphere) VM(ctx context.Context, ref string) (VM, error) {
	var m mo.VirtualMachine
	if err := property.DefaultCollector(v.client).RetrieveOne(ctx, v.ref(ref), vmProperties, &m); err != nil {
		return VM{}, vsphereError(err)
	}
	return toVM(m), nil
}

func (v *vsphere) StartSnapshot(ctx context.Context, ref, name, description string) (string, error) {
	task, err := object.NewVirtualMachine(v.client, v.ref(ref)).CreateSnapshot(ctx, name, description, false, false)
	if err != nil {
		return "", vsphereError(err)
	}
	return task.Reference().Value, nil
}

// snapshots returns the snapshots of a VM, which form a tree, as a list.
func (v *vsphere) snapshots(ctx context.Context, ref string) ([]types.VirtualMachineSnapshotTree, error) {
	var m mo.VirtualMachine
	if err := property.DefaultCollector(v.client).RetrieveOne(ctx, v.ref(ref), []string{"snapshot"}, &m); err != nil {
		return nil, vsphereError(err)
	}
	if m.Snapshot == nil {
		return nil, nil
	}
	list := slices.Clone(m.Snapshot.RootSnapshotList)
	for i := 0; i < len(list); i++ {
		list = append(list, list[i].ChildSnapshotList...)
	}
	return list, nil
}

func (v *vsphere) findSnapshot(ctx context.Context, ref, name string) (*types.ManagedObjectReference, error) {
	list, err := v.snapshots(ctx, ref)
	if err != nil {
		return nil, err
	}
	for _, s := range list {
		if s.Name == name {
			return &s.Snapshot, nil
		}
	}
	return nil, nil
}

func (v *vsphere) ListSnapshots(ctx context.Context, ref string) ([]Snapshot, error) {
	list, err := v.snapshots(ctx, ref)
	if err != nil {
		return nil, err
	}
	snapshots := make([]Snapshot, len(list))
	for i, s := range list {
		snapshots[i] = Snapshot{ID: s.Snapshot.Value, Name: s.Name, Description: strings.TrimSpace(s.Description), CreatedAt: s.CreateTime}
	}
	return snapshots, nil
}

func (v *vsphere) HasSnapshot(ctx context.Context, ref, name string) (bool, error) {
	found, err := v.findSnapshot(ctx, ref, name)
	return found != nil, err
}

func (v *vsphere) StartDelete(ctx context.Context, ref, name string) (string, error) {
	found, err := v.findSnapshot(ctx, ref, name)
	if err != nil {
		return "", err
	}
	if found == nil {
		return "", errors.New("the snapshot no longer exists")
	}
	// Snapshots that someone took afterwards stay.
	res, err := methods.RemoveSnapshot_Task(ctx, v.client, &types.RemoveSnapshot_Task{This: *found, RemoveChildren: false, Consolidate: types.NewBool(true)})
	if err != nil {
		return "", vsphereError(err)
	}
	return res.Returnval.Value, nil
}

func (v *vsphere) StartRollback(ctx context.Context, ref, snapshotID string, start bool) (string, error) {
	// The reference alone could also belong to another VM.
	list, err := v.snapshots(ctx, ref)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(list, func(s types.VirtualMachineSnapshotTree) bool { return s.Snapshot.Value == snapshotID })
	if i < 0 {
		return "", ErrSnapshotNotFound
	}
	// With its memory a snapshot also brings back that the VM was running.
	res, err := methods.RevertToSnapshot_Task(ctx, v.client, &types.RevertToSnapshot_Task{This: list[i].Snapshot, SuppressPowerOn: types.NewBool(!start)})
	if err != nil {
		return "", vsphereError(err)
	}
	return res.Returnval.Value, nil
}

func (v *vsphere) PowerOn(ctx context.Context, ref string) (bool, error) {
	var m mo.VirtualMachine
	if err := property.DefaultCollector(v.client).RetrieveOne(ctx, v.ref(ref), []string{"runtime.powerState"}, &m); err != nil {
		return false, vsphereError(err)
	}
	if m.Runtime.PowerState == types.VirtualMachinePowerStatePoweredOn {
		return true, nil
	}
	_, err := object.NewVirtualMachine(v.client, v.ref(ref)).PowerOn(ctx)
	return false, vsphereError(err)
}

func (v *vsphere) TaskDone(ctx context.Context, task string) (bool, error, error) {
	var t mo.Task
	err := property.DefaultCollector(v.client).RetrieveOne(ctx, types.ManagedObjectReference{Type: "Task", Value: task}, []string{"info"}, &t)
	if fault.Is(err, &types.ManagedObjectNotFound{}) {
		// vCenter forgets tasks some minutes after they ended.
		return true, nil, nil
	}
	if err != nil {
		return false, nil, vsphereError(err)
	}
	switch t.Info.State {
	case types.TaskInfoStateSuccess:
		return true, nil, nil
	case types.TaskInfoStateError:
		if t.Info.Error == nil {
			return true, errors.New("the vSphere task failed"), nil
		}
		if _, ok := t.Info.Error.Fault.(*types.TaskInProgress); ok {
			return true, ErrBusy, nil
		}
		return true, errors.New("vSphere: " + t.Info.Error.LocalizedMessage), nil //nolint:staticcheck // a name
	}
	return false, nil, nil
}
