package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// BridgeClient talks to the bridge with the Bot's bot key: the /e2e/v1 relay
// for keys and ciphertext, and /mcp for everything that carries no message
// content (contacts, invitations, search, blocks).
type BridgeClient struct {
	base, key string
	http      *http.Client
}

func NewBridgeClient(base, key string) *BridgeClient {
	return &BridgeClient{base: base, key: key, http: &http.Client{Timeout: 40 * time.Second}}
}

func (c *BridgeClient) do(ctx context.Context, method, path string, in any) (map[string]any, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("authorization", "Bearer "+c.key)
	req.Header.Set("content-type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("bridge answered %d with an unreadable body", res.StatusCode)
	}
	if res.StatusCode >= 400 {
		if e, ok := out["error"].(string); ok {
			return nil, errors.New(e)
		}
		return nil, fmt.Errorf("bridge answered %d", res.StatusCode)
	}
	return out, nil
}

func (c *BridgeClient) Relay(ctx context.Context, method, endpoint string, in any) (map[string]any, error) {
	return c.do(ctx, method, "/e2e/v1/"+endpoint, in)
}

// MCP forwards a JSON-RPC request to the bridge's MCP endpoint and returns
// the raw result.
func (c *BridgeClient) MCP(ctx context.Context, method string, params any) (json.RawMessage, error) {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/mcp", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("authorization", "Bearer "+c.key)
	req.Header.Set("content-type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var out struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("bridge MCP answered %d", res.StatusCode)
	}
	if out.Error != nil {
		return nil, errors.New(out.Error.Message)
	}
	return out.Result, nil
}

// CallTool runs a bridge tool and returns its structured result.
func (c *BridgeClient) CallTool(ctx context.Context, name string, args any) (map[string]any, error) {
	raw, err := c.MCP(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return nil, err
	}
	var r struct {
		Structured map[string]any `json:"structuredContent"`
		IsError    bool           `json:"isError"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	if r.IsError {
		if e, ok := r.Structured["error"].(string); ok {
			return nil, errors.New(e)
		}
		return nil, errors.New("the bridge refused")
	}
	return r.Structured, nil
}
