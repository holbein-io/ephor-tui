package api

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	baseURL string
	token   string
	http    *http.Client
	Header  http.Header
}

func NewClient(server, token string) *Client {
	return &Client{
		baseURL: strings.TrimRight(server, "/") + "/api/v1",
		token:   token,
		http:    &http.Client{Timeout: 30 * time.Second},
		Header:  http.Header{},
	}
}

type Error struct {
	Status  int
	Message string
	Method  string
	URL     string
	TraceID string
	Body    string
}

func (e *Error) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("api: %d %s", e.Status, e.Message)
	}
	return fmt.Sprintf("api: %d %s", e.Status, http.StatusText(e.Status))
}

func (c *Client) Me(ctx context.Context) (Me, error) {
	var out Me
	return out, c.do(ctx, http.MethodGet, "/auth/me", nil, nil, &out)
}

func (c *Client) NamespacePriority(ctx context.Context) ([]NamespacePriority, error) {
	var out []NamespacePriority
	return out, c.do(ctx, http.MethodGet, "/dashboard/namespace-priority", nil, nil, &out)
}

func (c *Client) Vulnerabilities(ctx context.Context, q Query) (VulnerabilityPage, error) {
	var out VulnerabilityPage
	return out, c.do(ctx, http.MethodGet, "/vulnerabilities", q.values(), nil, &out)
}

func (c *Client) Vulnerability(ctx context.Context, id int64) (VulnerabilityDetail, error) {
	var out VulnerabilityDetail
	return out, c.do(ctx, http.MethodGet, fmt.Sprintf("/vulnerabilities/%d", id), nil, nil, &out)
}

func (c *Client) Comments(ctx context.Context, id int64) ([]Comment, error) {
	var out []Comment
	return out, c.do(ctx, http.MethodGet, fmt.Sprintf("/comments/vulnerabilities/%d", id), nil, nil, &out)
}

func (c *Client) UpdateStatus(ctx context.Context, id int64, status string) error {
	body := map[string]any{"status": status, "apply_to_all": false}
	return c.do(ctx, http.MethodPatch, fmt.Sprintf("/vulnerabilities/%d/status", id), nil, body, nil)
}

func (c *Client) AddComment(ctx context.Context, id int64, text string) error {
	body := map[string]any{"body": text}
	return c.do(ctx, http.MethodPost, fmt.Sprintf("/comments/vulnerabilities/%d", id), nil, body, nil)
}

// Spring binds query params in camelCase; JSON bodies are snake_case
func (q Query) values() url.Values {
	v := url.Values{}
	set := func(k, val string) {
		if val != "" {
			v.Set(k, val)
		}
	}
	set("namespace", q.Namespace)
	set("search", q.Search)
	set("sortBy", q.SortBy)
	for _, s := range q.Severity {
		v.Add("severity", s)
	}
	for _, s := range q.Status {
		v.Add("status", s)
	}
	if q.KevOnly {
		v.Set("kevOnly", "true")
	}
	if q.DeployedOnly {
		v.Set("deployedOnly", "true")
	}
	if q.FixableOnly {
		v.Set("fixableOnly", "true")
	}
	if q.MinEpss > 0 {
		v.Set("minEpss", strconv.FormatFloat(q.MinEpss, 'f', -1, 64))
	}
	if q.Page > 0 {
		v.Set("page", strconv.Itoa(q.Page))
	}
	if q.Limit > 0 {
		v.Set("limit", strconv.Itoa(q.Limit))
	}
	return v
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, u, reqBody)
	if err != nil {
		return err
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		e := errorFrom(resp)
		e.Method, e.URL = method, u
		return e
	}
	// a proxy login page is HTML, not JSON
	if ct := resp.Header.Get("Content-Type"); out != nil && !strings.Contains(ct, "json") {
		return &Error{Status: resp.StatusCode, Message: "expected JSON, got " + ct + " (login page? check the token)", Method: method, URL: u}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func errorFrom(resp *http.Response) *Error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	e := &Error{Status: resp.StatusCode, Body: string(b)}
	var payload struct {
		Message string `json:"message"`
		Detail  string `json:"detail"`
		Error   string `json:"error"`
		TraceID string `json:"trace_id"`
	}
	if json.Unmarshal(b, &payload) == nil {
		e.Message = cmp.Or(payload.Message, payload.Detail, payload.Error)
		e.TraceID = payload.TraceID
	} else if strings.Contains(strings.ToLower(string(b)), "<html") {
		e.Message = "HTML response (login page? check the token)"
	}
	return e
}
