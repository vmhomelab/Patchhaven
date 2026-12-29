// Package adtest is a small stand-in for the LDAPS server of a domain controller.
package adtest

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// The account that may sign in, and the domain.
const (
	Username = "reader@ad.lab.test"
	Password = "test-password"
	Domain   = "DC=ad,DC=lab,DC=test"
)

// Entry is an object in the domain.
type Entry struct {
	DN         string
	Attributes map[string]string
}

// Server is the stand-in. Hold Mu to change its fields.
type Server struct {
	Port        int
	Fingerprint string

	Mu      sync.Mutex
	Entries []Entry
	// Refusal is the message for a sign-in that is refused, even with the right password.
	Refusal string
	// Requests counts the searches for computers, one for each page.
	Requests int
	// Changes counts the requests that are neither a sign-in nor a search.
	Changes int
}

// Computer returns an active computer account in OU=Servers.
func Computer(name string, extra map[string]string) Entry {
	id := sha256.Sum256([]byte(name))
	attributes := map[string]string{
		"objectGUID": string(id[:16]), "cn": name, "sAMAccountName": strings.ToUpper(name) + "$", "dNSHostName": strings.ToLower(name) + ".ad.lab.test",
		"operatingSystem": "Windows Server 2022 Standard", "userAccountControl": "4096", "objectCategory": "computer",
	}
	for k, v := range extra {
		attributes[k] = v
	}
	return Entry{DN: "CN=" + name + ",OU=Servers," + Domain, Attributes: attributes}
}

// Unit returns an organizational unit, such as "OU=Web,OU=Servers".
func Unit(rdns string) Entry {
	id := sha256.Sum256([]byte(rdns))
	return Entry{DN: rdns + "," + Domain, Attributes: map[string]string{"objectGUID": string(id[:16]), "objectCategory": "organizationalUnit"}}
}

// ComputerIn returns an active computer account in a unit.
func ComputerIn(rdns, name string) Entry {
	c := Computer(name, nil)
	c.DN = "CN=" + name + "," + rdns + "," + Domain
	return c
}

// New starts a server on localhost with a self-signed certificate.
func New(t testing.TB, entries ...Entry) *Server {
	t.Helper()
	// Only for its certificate.
	web := httptest.NewTLSServer(nil)
	cert := web.TLS.Certificates[0]
	web.Close()
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	sum := sha256.Sum256(cert.Certificate[0])
	s := &Server{Port: listener.Addr().(*net.TCPAddr).Port, Fingerprint: hex.EncodeToString(sum[:]), Entries: entries}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	return s
}

func (s *Server) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	signedIn := false
	for {
		request, err := ber.ReadPacket(conn)
		if err != nil || len(request.Children) < 2 {
			return
		}
		id, op := request.Children[0].Value.(int64), request.Children[1]
		var answers []*ber.Packet
		switch op.Tag {
		case ldap.ApplicationBindRequest:
			signedIn = s.accepts(op)
			if signedIn {
				answers = []*ber.Packet{message(id, result(ldap.ApplicationBindResponse, ldap.LDAPResultSuccess, ""))}
			} else {
				answers = []*ber.Packet{message(id, result(ldap.ApplicationBindResponse, ldap.LDAPResultInvalidCredentials, s.refusal()))}
			}
		case ldap.ApplicationSearchRequest:
			answers = s.search(id, request, signedIn)
		case ldap.ApplicationUnbindRequest:
			return
		default:
			s.Mu.Lock()
			s.Changes++
			s.Mu.Unlock()
			return
		}
		for _, a := range answers {
			if _, err := conn.Write(a.Bytes()); err != nil {
				return
			}
		}
	}
}

func (s *Server) accepts(op *ber.Packet) bool {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	return s.Refusal == "" && op.Children[1].Data.String() == Username && op.Children[2].Data.String() == Password
}

func (s *Server) refusal() string {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if s.Refusal == "" {
		return "80090308: LdapErr: DSID-0C090439, comment: AcceptSecurityContext error, data 52e, v4563"
	}
	return s.Refusal
}

// search answers the searches of Patchhaven: for the domain, computers, units and one object.
func (s *Server) search(id int64, request *ber.Packet, signedIn bool) []*ber.Packet {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	op := request.Children[1]
	base, whole := op.Children[0].Data.String(), op.Children[1].Value.(int64) == ldap.ScopeWholeSubtree
	if base == "" {
		return []*ber.Packet{
			message(id, entry(Entry{Attributes: map[string]string{"defaultNamingContext": Domain}})),
			message(id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess, "")),
		}
	}
	if !signedIn {
		return []*ber.Packet{message(id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultOperationsError, "a successful bind must be completed"))}
	}
	filter, _ := ldap.DecompileFilter(op.Children[6])
	category := strings.TrimSuffix(strings.TrimPrefix(filter, "(objectCategory="), ")")
	var found []Entry
	exists := strings.EqualFold(base, Domain)
	for _, e := range s.Entries {
		if whole && strings.HasSuffix(e.DN, ","+base) {
			exists = true
			if e.Attributes["objectCategory"] == category {
				found = append(found, e)
			}
		} else if e.DN == base {
			exists, found = true, append(found, e)
		}
	}
	if !exists {
		return []*ber.Packet{message(id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultNoSuchObject, "no such object"))}
	}
	done := message(id, result(ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess, ""))
	if whole {
		if category == "computer" {
			s.Requests++
		}
		found = page(request, found, done)
	}
	var answers []*ber.Packet
	for _, e := range found {
		answers = append(answers, message(id, entry(e)))
	}
	return append(answers, done)
}

// page cuts out the page that the request asks for and says in done where the next one starts.
func page(request *ber.Packet, found []Entry, done *ber.Packet) []Entry {
	if len(request.Children) < 3 {
		return found
	}
	control, err := ldap.DecodeControl(request.Children[2].Children[0])
	paging, ok := control.(*ldap.ControlPaging)
	if err != nil || !ok {
		return found
	}
	start, _ := strconv.Atoi(string(paging.Cookie))
	end := min(start+int(paging.PagingSize), len(found))
	next := ldap.NewControlPaging(0)
	if end < len(found) {
		next.SetCookie([]byte(strconv.Itoa(end)))
	}
	controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "Controls")
	controls.AppendChild(next.Encode())
	done.AppendChild(controls)
	return found[start:end]
}

func message(id int64, op *ber.Packet) *ber.Packet {
	p := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	p.AppendChild(op)
	return p
}

func text(value string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "")
}

func result(tag ber.Tag, code int64, diagnostic string) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "Result")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	p.AppendChild(text(""))
	p.AppendChild(text(diagnostic))
	return p
}

func entry(e Entry) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "Entry")
	p.AppendChild(text(e.DN))
	attributes := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attributes")
	for name, value := range e.Attributes {
		attribute := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
		attribute.AppendChild(text(name))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Values")
		values.AppendChild(text(value))
		attribute.AppendChild(values)
		attributes.AppendChild(attribute)
	}
	p.AppendChild(attributes)
	return p
}
