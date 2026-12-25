package discovery

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// CoordRecord matches the device record exchanged with the private Coord server.
// Coord NEVER receives Bearer tokens, commands, file contents, or job logs.
type CoordRecord struct {
	DeviceID        string    `json:"device_id"`
	HostName        string    `json:"host_name"`
	Candidates      []string  `json:"candidates"`
	UDPPort         int       `json:"udp_port,omitempty"`
	ObservedIP      string    `json:"observed_ip,omitempty"`
	CertSHA256Short string    `json:"cert_sha256_short,omitempty"`
	Online          bool      `json:"online"`
	LastSeen        time.Time `json:"last_seen"`
}

// SignalMessage is an ephemeral P2P signaling message relayed via Coord.
type SignalMessage struct {
	From      string    `json:"from"`
	Kind      string    `json:"kind"` // offer, answer, punch
	UDPAddr   string    `json:"udp_addr,omitempty"`
	Nonce     string    `json:"nonce,omitempty"`
	CreatedAt time.Time `json:"created_at,omitempty"`
}

// CoordClient communicates with a user-deployed private Coord service.
type CoordClient struct {
	BaseURL string
	Secret  string
	HTTP    *http.Client
}

// NewCoordClient constructs a CoordClient with safe defaults.
func NewCoordClient(baseURL, secret string) *CoordClient {
	return &CoordClient{
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		Secret:  strings.TrimSpace(secret),
		HTTP: &http.Client{
			Timeout: 6 * time.Second,
		},
	}
}

func (c *CoordClient) doJSON(ctx context.Context, method, path string, reqBody any, respOut any) error {
	if c.BaseURL == "" {
		return fmt.Errorf("coord_url is empty")
	}
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Secret != "" {
		req.Header.Set("X-Coord-Secret", c.Secret)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("coord %s %s failed (%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if respOut != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, respOut); err != nil {
			return fmt.Errorf("decode coord response: %w", err)
		}
	}
	return nil
}

// Register registers or refreshes a host's candidate addresses with Coord.
func (c *CoordClient) Register(ctx context.Context, rec CoordRecord) (CoordRecord, error) {
	var out CoordRecord
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/register", rec, &out)
	return out, err
}

// Heartbeat updates a host's liveness and latest DHCP/campus candidate addresses.
func (c *CoordClient) Heartbeat(ctx context.Context, rec CoordRecord) (CoordRecord, error) {
	var out CoordRecord
	err := c.doJSON(ctx, http.MethodPost, "/api/v1/heartbeat", rec, &out)
	return out, err
}

// LookupDevice queries a single device's latest candidate addresses by device_id.
func (c *CoordClient) LookupDevice(ctx context.Context, deviceID string) (CoordRecord, error) {
	var out CoordRecord
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/device/"+url.PathEscape(deviceID), nil, &out)
	return out, err
}

// ListDevices lists all online devices registered on Coord (for pair discovery).
func (c *CoordClient) ListDevices(ctx context.Context) ([]CoordRecord, error) {
	var resp struct {
		Devices []CoordRecord `json:"devices"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/devices", nil, &resp)
	return resp.Devices, err
}

// PostSignal posts an ephemeral P2P signaling message to targetDeviceID's mailbox.
func (c *CoordClient) PostSignal(ctx context.Context, targetDeviceID string, msg SignalMessage) error {
	return c.doJSON(ctx, http.MethodPost, "/api/v1/signal/"+url.PathEscape(targetDeviceID), msg, nil)
}

// PollSignals retrieves and drains pending P2P signaling messages for deviceID.
func (c *CoordClient) PollSignals(ctx context.Context, deviceID string) ([]SignalMessage, error) {
	var resp struct {
		Messages []SignalMessage `json:"messages"`
	}
	err := c.doJSON(ctx, http.MethodGet, "/api/v1/signal/"+url.PathEscape(deviceID), nil, &resp)
	return resp.Messages, err
}
