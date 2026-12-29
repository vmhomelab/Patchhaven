// Package activedirectory reads the computer accounts of a domain over LDAPS and finds the hosts
// they belong to. It never changes anything in the domain.
package activedirectory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	"github.com/go-ldap/ldap/v3"
)

const (
	// DefaultPort is the port of LDAPS.
	DefaultPort = 636

	requestTimeout  = 10 * time.Second
	pageSize        = 500
	accountDisabled = 0x2
	// filetimeEpoch is 1970 in the time format of Windows, 100 ns steps since 1601.
	filetimeEpoch = 116444736000000000
)

// Group managed service accounts are computers too, but have another category.
const (
	computerFilter = "(objectCategory=computer)"
	unitFilter     = "(objectCategory=organizationalUnit)"
)

var computerAttributes = []string{
	"objectGUID", "cn", "sAMAccountName", "dNSHostName", "description", "managedBy", "operatingSystem", "operatingSystemVersion",
	"userAccountControl", "lastLogonTimestamp", "lastLogon", "whenCreated",
}

var errNoComputers = errors.New("the account does not see any computers. Check the search base and what the account may read")

// Server says where the domain controller is and how to sign in to it.
type Server struct {
	Host     string
	Port     int
	Username string // user@domain, DOMAIN\user or a distinguished name
	Password string
	// Fingerprint pins the certificate by its SHA-256 hash. Without one it must be valid.
	Fingerprint string
	// BaseDN limits the search to a part of the domain. Empty means the whole domain.
	BaseDN string
}

// Domain is what Read finds.
type Domain struct {
	Computers []Computer
	Units     []Unit
}

// Unit is an organizational unit.
type Unit struct {
	ID   string   // objectGUID
	Path []string // the names from the top down, its own last
}

// Computer is a computer account.
type Computer struct {
	ID          string // objectGUID
	Name        string
	DNSName     string
	OU          string // such as "Servers / Web"
	UnitID      string // the closest organizational unit, or empty
	Description string
	ManagedBy   string
	OS          string
	OSVersion   string
	Enabled     bool
	// LastLogonAt can be up to 14 days too early, because domain controllers exchange it rarely.
	// It is zero if the computer has never signed in.
	LastLogonAt time.Time
	CreatedAt   time.Time
}

// Read signs in and returns all computer accounts and organizational units.
func Read(ctx context.Context, s Server) (*Domain, error) {
	dialer := &net.Dialer{Timeout: requestTimeout}
	conn, err := ldap.DialURL("ldaps://"+net.JoinHostPort(s.Host, strconv.Itoa(s.Port)),
		ldap.DialWithTLSConfig(hypervisor.TLSConfig(s.Fingerprint, s.Host)), ldap.DialWithDialer(dialer))
	if err != nil {
		return nil, problem(ctx, err)
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	conn.SetTimeout(requestTimeout)

	if err := conn.Bind(s.Username, s.Password); err != nil {
		return nil, problem(ctx, err)
	}
	if s.BaseDN == "" {
		if s.BaseDN, err = domainOf(conn); err != nil {
			return nil, problem(ctx, err)
		}
	}
	found, err := conn.SearchWithPaging(search(s.BaseDN, ldap.ScopeWholeSubtree, computerFilter, computerAttributes), pageSize)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return nil, errors.New("the search base does not exist, or the account may not see it")
	}
	if err != nil {
		return nil, problem(ctx, err)
	}
	units, unitIDs, err := readUnits(conn, s.BaseDN)
	if err != nil {
		return nil, problem(ctx, err)
	}
	computers := make([]Computer, 0, len(found.Entries))
	managers := map[string]string{}
	for _, e := range found.Entries {
		c, ok := computerOf(e)
		if !ok {
			continue
		}
		if dn := e.GetAttributeValue("managedBy"); dn != "" {
			name, known := managers[dn]
			if !known {
				if name, err = nameOf(conn, dn); err != nil {
					return nil, problem(ctx, err)
				}
				managers[dn] = name
			}
			c.ManagedBy = name
		}
		// It can also be in a container within a unit.
		for path := pathOf(e.DN); c.UnitID == "" && len(path) > 1; {
			path = path[:len(path)-1]
			c.UnitID = unitIDs[pathKey(path)]
		}
		computers = append(computers, c)
	}
	if len(computers) == 0 {
		return nil, errNoComputers
	}
	return &Domain{Computers: computers, Units: units}, nil
}

func readUnits(conn *ldap.Conn, base string) ([]Unit, map[string]string, error) {
	found, err := conn.SearchWithPaging(search(base, ldap.ScopeWholeSubtree, unitFilter, []string{"objectGUID"}), pageSize)
	if err != nil {
		return nil, nil, err
	}
	var units []Unit
	ids := map[string]string{}
	for _, e := range found.Entries {
		u := Unit{ID: guid(e.GetRawAttributeValue("objectGUID")), Path: pathOf(e.DN)}
		if u.ID != "" && len(u.Path) > 0 {
			units = append(units, u)
			ids[pathKey(u.Path)] = u.ID
		}
	}
	return units, ids, nil
}

func pathKey(path []string) string { return strings.ToLower(strings.Join(path, "\x00")) }

func search(base string, scope int, filter string, attributes []string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(base, scope, ldap.NeverDerefAliases, 0, 0, false, filter, attributes, nil)
}

// domainOf asks the server which domain it serves.
func domainOf(conn *ldap.Conn) (string, error) {
	found, err := conn.Search(search("", ldap.ScopeBaseObject, "(objectClass=*)", []string{"defaultNamingContext"}))
	if err != nil {
		return "", err
	}
	if len(found.Entries) > 0 {
		if base := found.Entries[0].GetAttributeValue("defaultNamingContext"); base != "" {
			return base, nil
		}
	}
	return "", errors.New("the server does not answer like a domain controller. Enter a search base if it is one")
}

// nameOf returns the name of a user or group. The account may lack the right to read it.
func nameOf(conn *ldap.Conn, dn string) (string, error) {
	found, err := conn.Search(search(dn, ldap.ScopeBaseObject, "(objectClass=*)", []string{"displayName"}))
	if ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
		return "", err
	}
	if err == nil && len(found.Entries) > 0 {
		if name := clean(found.Entries[0].GetAttributeValue("displayName")); name != "" {
			return name, nil
		}
	}
	parts := pathOf(dn)
	if len(parts) == 0 {
		return clean(dn), nil
	}
	return parts[len(parts)-1], nil
}

func computerOf(e *ldap.Entry) (Computer, bool) {
	id := guid(e.GetRawAttributeValue("objectGUID"))
	name := clean(strings.TrimSuffix(e.GetAttributeValue("sAMAccountName"), "$"))
	if name == "" {
		name = clean(e.GetAttributeValue("cn"))
	}
	if id == "" || name == "" {
		return Computer{}, false
	}
	flags, _ := strconv.ParseInt(e.GetAttributeValue("userAccountControl"), 10, 64)
	c := Computer{
		ID: id, Name: name,
		DNSName:     clean(e.GetAttributeValue("dNSHostName")),
		Description: clean(e.GetAttributeValue("description")),
		OS:          clean(e.GetAttributeValue("operatingSystem")),
		OSVersion:   clean(e.GetAttributeValue("operatingSystemVersion")),
		Enabled:     flags&accountDisabled == 0,
		// The first is the same on all domain controllers, the second is newer but only
		// counts sign-ins at this one.
		LastLogonAt: filetime(e.GetAttributeValue("lastLogonTimestamp")),
	}
	if t := filetime(e.GetAttributeValue("lastLogon")); t.After(c.LastLogonAt) {
		c.LastLogonAt = t
	}
	if parts := pathOf(e.DN); len(parts) > 0 {
		c.OU = strings.Join(parts[:len(parts)-1], " / ")
	}
	if t, err := time.Parse("20060102150405.0Z", e.GetAttributeValue("whenCreated")); err == nil {
		c.CreatedAt = t
	}
	return c, true
}

// pathOf returns the parts of a distinguished name from the top down, without the domain.
func pathOf(dn string) []string {
	parsed, err := ldap.ParseDN(dn)
	if err != nil {
		return nil
	}
	var parts []string
	for _, rdn := range slices.Backward(parsed.RDNs) {
		if a := rdn.Attributes[0]; !strings.EqualFold(a.Type, "DC") {
			parts = append(parts, clean(a.Value))
		}
	}
	return parts
}

// guid formats an objectGUID the way Windows shows it.
func guid(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%x-%x", b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8:10], b[10:])
}

func filetime(raw string) time.Time {
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= filetimeEpoch {
		return time.Time{}
	}
	n -= filetimeEpoch
	return time.Unix(n/1e7, n%1e7*100).UTC()
}

// clean removes what the database refuses to store.
func clean(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", ""))
}

// problem puts an error into words for a user. A CertificateError stays one.
func problem(ctx context.Context, err error) error {
	var cert *hypervisor.CertificateError
	if errors.As(err, &cert) {
		return cert
	}
	if ctx.Err() != nil {
		return errors.New("the domain controller did not answer in time")
	}
	var answer *ldap.Error
	if !errors.As(err, &answer) {
		return err
	}
	switch answer.ResultCode {
	case ldap.LDAPResultInvalidCredentials:
		return errors.New(signInProblem(answer.Error()))
	case ldap.ErrorNetwork:
		return answer.Err
	}
	return fmt.Errorf("the domain controller answered: %s", clean(answer.Error()))
}

// signInProblem reads the reason that Active Directory hides in its message.
func signInProblem(message string) string {
	for code, reason := range map[string]string{
		"data 530": "the account may not sign in at this time", "data 532": "the password of the account has expired",
		"data 533": "the account is disabled", "data 701": "the account has expired",
		"data 773": "the account has to change its password first", "data 775": "the account is locked",
	} {
		if strings.Contains(message, code) {
			return reason
		}
	}
	return "the user name or the password is wrong"
}
