package activedirectory

import (
	"context"
	"errors"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/database"
	"github.com/PatchMon/PatchMon/server-source-code/internal/db"
	"github.com/PatchMon/PatchMon/server-source-code/internal/util"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var errPassword = errors.New("the saved password cannot be read any more. Enter it again")

// Service keeps the copy of the computer accounts up to date.
type Service struct{ enc *util.Encryption }

// New creates the service.
func New(enc *util.Encryption) *Service { return &Service{enc: enc} }

// Load returns the computers as they were last read, together with the hosts.
func Load(ctx context.Context, q *db.Queries) (*Overview, error) {
	computers, err := q.ListADComputers(ctx)
	if err != nil {
		return nil, err
	}
	hosts, err := q.ListADHosts(ctx)
	if err != nil {
		return nil, err
	}
	return Combine(computers, hosts), nil
}

// Refresh reads the domain again. Without a connection it does nothing. If it fails, the
// computers stay as they were and the page shows why.
func (s *Service) Refresh(ctx context.Context, d *database.DB) error {
	conn, err := d.Queries.GetADConnection(ctx)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	domain, err := s.read(ctx, conn)
	if err != nil {
		message := err.Error()
		// The request may have run out of time.
		saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return errors.Join(err, d.Queries.SetADReadFailed(saveCtx, db.SetADReadFailedParams{LastError: &message, UpdatedAt: conn.UpdatedAt}))
	}
	return Store(ctx, d, conn.UpdatedAt, domain)
}

func (s *Service) read(ctx context.Context, conn db.AdConnection) (*Domain, error) {
	if s.enc == nil {
		return nil, errPassword
	}
	password, err := s.enc.Decrypt(conn.Password)
	if err != nil || password == "" {
		return nil, errPassword
	}
	return Read(ctx, Server{
		Host: conn.Host, Port: int(conn.Port), Username: conn.Username, Password: password, Fingerprint: conn.CertFingerprint, BaseDN: conn.BaseDn,
	})
}

// Store replaces the copy of the domain, unless the connection was changed or deleted since it
// was read, and updates the host groups.
func Store(ctx context.Context, d *database.DB, connection pgtype.Timestamp, domain *Domain) error {
	tx, err := d.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	q := d.Queries.WithTx(tx)
	current, err := q.LockADConnection(ctx)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !current.Time.Equal(connection.Time) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := q.DeleteADComputers(ctx); err != nil {
		return err
	}
	columns := []string{"id", "name", "dns_name", "ou", "description", "managed_by", "os", "os_version", "enabled", "last_logon_at", "created_at", "ou_id"}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"ad_computers"}, columns, pgx.CopyFromSlice(len(domain.Computers), func(i int) ([]any, error) {
		c := domain.Computers[i]
		return []any{c.ID, c.Name, c.DNSName, c.OU, c.Description, c.ManagedBy, c.OS, c.OSVersion, c.Enabled, timestamp(c.LastLogonAt), timestamp(c.CreatedAt), pgtype.Text{String: c.UnitID, Valid: c.UnitID != ""}}, nil
	})); err != nil {
		return err
	}
	if err := q.DeleteADOUs(ctx); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"ad_ous"}, []string{"id", "path"}, pgx.CopyFromSlice(len(domain.Units), func(i int) ([]any, error) {
		return []any{domain.Units[i].ID, domain.Units[i].Path}, nil
	})); err != nil {
		return err
	}
	if err := q.SetADReadSucceeded(ctx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	return UpdateGroups(ctx, d)
}

func timestamp(t time.Time) pgtype.Timestamp {
	return pgtype.Timestamp{Time: t, Valid: !t.IsZero()}
}
