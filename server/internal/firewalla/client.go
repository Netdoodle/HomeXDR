// Package firewalla reads flows and alarms from Firewalla's MSP API and turns them into
// firewall events and alerts. Firewalla boxes have no syslog export, so the MSP cloud
// API (an MSP subscription; the trial includes it) is the only supported way to get
// their logs out.
package firewalla

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxBody        = 32 << 20
	requestTimeout = 30 * time.Second
)

// ErrAuth means the MSP API refused the token.
var ErrAuth = errors.New("Firewalla MSP refused the API token")

// Client talks to one MSP account's API.
type Client struct {
	base  *url.URL
	token string
	hc    *http.Client
}

// ParseURL checks an MSP address: https on firewalla.net (your MSP domain, such as
// https://mydomain.firewalla.net). The token goes with every request, so it is never
// sent anywhere else or in the clear.
func ParseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return nil, errors.New("enter your MSP address, such as https://mydomain.firewalla.net")
	}
	if u.Scheme != "https" {
		return nil, errors.New("the MSP address must start with https://")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("enter only the MSP address, such as https://mydomain.firewalla.net")
	}
	host := strings.ToLower(u.Hostname())
	if host != "firewalla.net" && !strings.HasSuffix(host, ".firewalla.net") {
		return nil, errors.New("the MSP address must be on firewalla.net, such as https://mydomain.firewalla.net")
	}
	if u.Port() != "" && u.Port() != "443" {
		return nil, errors.New("the MSP address takes no port")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	if u.Path != "" && u.Path != "/api" {
		return nil, errors.New("enter only the MSP address, such as https://mydomain.firewalla.net")
	}
	return u, nil
}

// NewClient returns a client for the settings' address and token.
func NewClient(set Settings) (*Client, error) {
	u, err := ParseURL(set.URL)
	if err != nil {
		return nil, err
	}
	return newClient(u, set.Token, &http.Client{Timeout: requestTimeout}), nil
}

func newClient(base *url.URL, token string, hc *http.Client) *Client {
	return &Client{base: base, token: token, hc: hc}
}

// Page is one page of a search endpoint (flows or alarms), newest first.
type Page[T any] struct {
	Count      int     `json:"count"`
	Results    []T     `json:"results"`
	NextCursor *string `json:"next_cursor"`
}

// Boxes lists the account's Firewalla boxes.
func (c *Client) Boxes(ctx context.Context) ([]Box, error) {
	var out []Box
	return out, c.get(ctx, "/v2/boxes", nil, &out)
}

// Flows returns one page of flows matching query.
func (c *Client) Flows(ctx context.Context, query, cursor string, limit int) (*Page[Flow], error) {
	var out Page[Flow]
	return &out, c.get(ctx, "/v2/flows", searchParams(query, cursor, limit), &out)
}

// Alarms returns one page of alarms matching query.
func (c *Client) Alarms(ctx context.Context, query, cursor string, limit int) (*Page[Alarm], error) {
	var out Page[Alarm]
	return &out, c.get(ctx, "/v2/alarms", searchParams(query, cursor, limit), &out)
}

func searchParams(query, cursor string, limit int) url.Values {
	q := url.Values{}
	if query != "" {
		q.Set("query", query)
	}
	q.Set("sortBy", "ts:desc")
	q.Set("limit", strconv.Itoa(limit))
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	return q
}

func (c *Client) get(ctx context.Context, path string, q url.Values, v any) error {
	u := *c.base
	u.Path = c.base.Path + path
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Token "+c.token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("reach Firewalla MSP: %w", scrub(err, c.token))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return fmt.Errorf("read Firewalla MSP's answer: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return ErrAuth
	case resp.StatusCode == http.StatusTooManyRequests:
		return errors.New("Firewalla MSP is rate limiting HomeXDR; it will try again on the next poll")
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("Firewalla MSP answered %s for %s", resp.Status, path)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("Firewalla MSP sent an answer HomeXDR could not read for %s: %w", path, err)
	}
	return nil
}

// scrub keeps the token out of error text, should a transport error ever quote a header.
func scrub(err error, token string) error {
	if token == "" || !strings.Contains(err.Error(), token) {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), token, "[token]"))
}
