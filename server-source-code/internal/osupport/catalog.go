// Package osupport tells until when an operating system release gets security
// updates. The dates come from https://endoflife.date (MIT licence, see
// endoflife.LICENSE). A copy is part of the server, so it also works without
// internet access, and a running server looks for newer dates once a day.
package osupport

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

const (
	apiURL          = "https://endoflife.date/api/v1/products/"
	refreshInterval = 24 * time.Hour
	retryInterval   = time.Hour
	maxResponseSize = 4 << 20
)

//go:embed endoflife.json
var embedded []byte

// product and release hold the part of an endoflife.date product that is needed here.
type product struct {
	Name   string `json:"name"`
	Labels struct {
		// Eoes names the extended support of the vendor, which usually costs extra.
		Eoes string `json:"eoes"`
	} `json:"labels"`
	Releases []release `json:"releases"`
}

type release struct {
	Name     string `json:"name"`
	IsEol    bool   `json:"isEol"`
	EolFrom  string `json:"eolFrom"`
	EoesFrom string `json:"eoesFrom"`
}

// Catalog knows the releases of every supported operating system.
type Catalog struct {
	url    string
	client *http.Client

	mu       sync.RWMutex
	products map[string]product
}

// Default is the catalog of the running server.
var Default = newCatalog(apiURL)

func newCatalog(url string) *Catalog {
	var list []product
	if err := json.Unmarshal(embedded, &list); err != nil {
		panic(fmt.Sprintf("osupport: embedded data: %v", err))
	}
	c := &Catalog{url: url, client: &http.Client{Timeout: 20 * time.Second}, products: make(map[string]product, len(list))}
	for _, p := range list {
		c.products[p.Name] = p
	}
	return c
}

// Run keeps the dates up to date until ctx ends.
func (c *Catalog) Run(ctx context.Context, log *slog.Logger) {
	for {
		wait := refreshInterval
		if err := c.refresh(ctx); err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Debug("os support dates: refresh failed, keeping the known dates", "error", err)
			wait = retryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// refresh asks for every product, not only for those in use, so the requests
// say nothing about the hosts. A product that cannot be read keeps its dates.
func (c *Catalog) refresh(ctx context.Context) error {
	c.mu.RLock()
	names := make([]string, 0, len(c.products))
	for name := range c.products {
		names = append(names, name)
	}
	c.mu.RUnlock()

	var errs []error
	for _, name := range names {
		p, err := c.fetch(ctx, name)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, err))
			// Without a connection every further request would only wait for the timeout.
			if len(errs) == 3 {
				break
			}
			continue
		}
		c.mu.Lock()
		c.products[name] = p
		c.mu.Unlock()
	}
	return errors.Join(errs...)
}

func (c *Catalog) fetch(ctx context.Context, name string) (product, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url+name+"/", nil)
	if err != nil {
		return product{}, err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return product{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return product{}, fmt.Errorf("status %d", resp.StatusCode)
	}
	var body struct {
		Result product `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseSize)).Decode(&body); err != nil {
		return product{}, err
	}
	if len(body.Result.Releases) == 0 {
		return product{}, errors.New("no releases in the answer")
	}
	body.Result.Name = name
	return body.Result, nil
}

func (c *Catalog) release(productName string, names ...string) (product, release, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	p := c.products[productName]
	for _, name := range names {
		for _, r := range p.Releases {
			if r.Name == name {
				return p, r, true
			}
		}
	}
	return product{}, release{}, false
}
