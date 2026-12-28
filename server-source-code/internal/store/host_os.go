package store

import (
	"context"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
)

// HostOS is the operating system of one host as its agent reported it.
type HostOS struct {
	ID, OSType, OSVersion, KernelVersion string
}

// HostOperatingSystems returns the operating system of every host.
func HostOperatingSystems(ctx context.Context, db database.DBProvider) ([]HostOS, error) {
	rows, err := db.DB(ctx).Raw(ctx, `SELECT id, os_type, os_version, COALESCE(kernel_version, '') FROM hosts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var hosts []HostOS
	for rows.Next() {
		var h HostOS
		if err := rows.Scan(&h.ID, &h.OSType, &h.OSVersion, &h.KernelVersion); err != nil {
			return nil, err
		}
		hosts = append(hosts, h)
	}
	return hosts, rows.Err()
}
