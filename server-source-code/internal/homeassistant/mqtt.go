package homeassistant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PatchMon/PatchMon/server-source-code/internal/hypervisor"
	mqtt "github.com/eclipse/paho.mqtt.golang"
)

const (
	mqttTimeout    = 10 * time.Second
	qosAtLeastOnce = 1

	payloadOnline  = "online"
	payloadOffline = "offline"
	payloadInstall = "install"
)

var errTimeout = errors.New("the broker did not answer in time")

// Broker says where the MQTT broker is and how to sign in to it.
type Broker struct {
	Host     string
	Port     int
	TLS      bool
	Username string
	Password string
	// Fingerprint pins the certificate by its SHA-256 hash. Without one it must be valid.
	Fingerprint string
}

func (b Broker) options(clientID string) *mqtt.ClientOptions {
	scheme := "tcp"
	if b.TLS {
		scheme = "ssl"
	}
	o := mqtt.NewClientOptions().
		AddBroker(scheme + "://" + net.JoinHostPort(b.Host, strconv.Itoa(b.Port))).
		SetClientID(clientID).
		SetProtocolVersion(4).
		// A clean session, so that the broker never delivers an old install command later.
		SetCleanSession(true).
		SetAutoReconnect(false).
		SetConnectTimeout(mqttTimeout).
		SetWriteTimeout(mqttTimeout).
		SetDialer(&net.Dialer{Timeout: mqttTimeout})
	if b.TLS {
		o.SetTLSConfig(hypervisor.TLSConfig(b.Fingerprint, b.Host))
	}
	if b.Username != "" {
		o.SetUsername(b.Username).SetPassword(b.Password)
	}
	return o
}

// Check signs in to the broker and out again.
func Check(ctx context.Context, b Broker) error {
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	client := mqtt.NewClient(b.options("patchhaven-check-" + hex.EncodeToString(suffix)))
	if err := wait(ctx, client.Connect()); err != nil {
		return err
	}
	client.Disconnect(100)
	return nil
}

// Problem describes an error of a connection to a user.
func Problem(err error) string {
	return strings.TrimPrefix(err.Error(), "network Error : ")
}

func wait(ctx context.Context, t mqtt.Token) error {
	timer := time.NewTimer(mqttTimeout + time.Second)
	defer timer.Stop()
	select {
	case <-t.Done():
		return t.Error()
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errTimeout
	}
}

// topics are where one Patchhaven server publishes on a broker.
type topics struct{ base, discovery string }

func newTopics(instanceID, discoveryPrefix string) topics {
	return topics{base: "patchhaven/" + instanceID, discovery: discoveryPrefix}
}

func (t topics) status() string               { return t.base + "/status" }
func (t topics) host(id, topic string) string { return t.base + "/host/" + id + "/" + topic }
func (t topics) config(id string) string {
	return t.discovery + "/device/patchhaven_" + id + "/config"
}

// hostID returns the host that a topic such as patchhaven/1a2b3c4d/host/<id>/state is about.
func (t topics) hostID(topic, last string) (string, bool) {
	rest, ok := strings.CutPrefix(topic, t.base+"/host/")
	if !ok {
		return "", false
	}
	id, ok := strings.CutSuffix(rest, "/"+last)
	return id, ok && id != "" && !strings.Contains(id, "/")
}

// connection is a signed-in session with the broker.
type connection struct {
	client mqtt.Client
	topics topics
	// sent holds the last payload of each topic, so that only changes are published.
	sent map[string]string

	mu sync.Mutex
	// published are the hosts that the broker has something about, also from before a restart.
	published map[string]bool
}

// connect signs in and announces this server. onInstall and onLost run on goroutines of the client.
func connect(ctx context.Context, b Broker, clientID string, t topics, onInstall func(hostID string), onLost func(error)) (*connection, error) {
	c := &connection{topics: t, sent: map[string]string{}, published: map[string]bool{}}
	o := b.options(clientID).
		SetWill(t.status(), payloadOffline, qosAtLeastOnce, true).
		SetConnectionLostHandler(func(_ mqtt.Client, err error) { onLost(err) })
	c.client = mqtt.NewClient(o)
	if err := wait(ctx, c.client.Connect()); err != nil {
		return nil, err
	}
	err := c.subscribe(ctx, t.host("+", "state"), func(_ mqtt.Client, m mqtt.Message) {
		if id, ok := t.hostID(m.Topic(), "state"); ok && len(m.Payload()) > 0 {
			c.mu.Lock()
			c.published[id] = true
			c.mu.Unlock()
		}
	})
	if err == nil {
		err = c.subscribe(ctx, t.host("+", payloadInstall), func(_ mqtt.Client, m mqtt.Message) {
			// A retained command would install again with every connection.
			if id, ok := t.hostID(m.Topic(), payloadInstall); ok && !m.Retained() && string(m.Payload()) == payloadInstall {
				onInstall(id)
			}
		})
	}
	if err == nil {
		err = c.publish(ctx, t.status(), payloadOnline)
	}
	if err != nil {
		c.client.Disconnect(100)
		return nil, err
	}
	return c, nil
}

func (c *connection) subscribe(ctx context.Context, topic string, handler mqtt.MessageHandler) error {
	token := c.client.Subscribe(topic, qosAtLeastOnce, handler)
	if err := wait(ctx, token); err != nil {
		return fmt.Errorf("the broker refused the subscription: %w", err)
	}
	if st, ok := token.(*mqtt.SubscribeToken); ok {
		for _, granted := range st.Result() {
			if granted == 0x80 {
				return errors.New("the account may not subscribe to " + topic)
			}
		}
	}
	return nil
}

// publish sends a retained message unless the topic already has this payload.
func (c *connection) publish(ctx context.Context, topic, payload string) error {
	if last, ok := c.sent[topic]; ok && last == payload {
		return nil
	}
	if err := wait(ctx, c.client.Publish(topic, qosAtLeastOnce, true, payload)); err != nil {
		return err
	}
	c.sent[topic] = payload
	return nil
}

// publishHost sends the state before the description, so that Home Assistant never shows a new
// host without values.
func (c *connection) publishHost(ctx context.Context, m hostMessages) error {
	return errors.Join(
		c.publish(ctx, c.topics.host(m.hostID, "state"), m.state),
		c.publish(ctx, c.topics.host(m.hostID, "update"), m.update),
		c.publish(ctx, c.topics.config(m.hostID), m.config),
	)
}

// removeHost clears the retained messages, which deletes the device in Home Assistant.
func (c *connection) removeHost(ctx context.Context, id string) error {
	for _, topic := range []string{c.topics.config(id), c.topics.host(id, "update"), c.topics.host(id, "state")} {
		if err := wait(ctx, c.client.Publish(topic, qosAtLeastOnce, true, "")); err != nil {
			return err
		}
		delete(c.sent, topic)
	}
	c.mu.Lock()
	delete(c.published, id)
	c.mu.Unlock()
	return nil
}

func (c *connection) publishedHosts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Collect(maps.Keys(c.published))
}

// close signs out. Home Assistant shows the hosts as unavailable when offline is set.
func (c *connection) close(ctx context.Context, offline bool) {
	if offline && c.client.IsConnectionOpen() {
		_ = c.publish(ctx, c.topics.status(), payloadOffline)
	}
	c.client.Disconnect(250)
}
