package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVulnerabilitiesQueryAndDecode(t *testing.T) {
	var gotQuery, gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/vulnerabilities" {
			t.Errorf("path = %s", r.URL.Path)
		}
		gotQuery = r.URL.RawQuery
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":[{"id":7,"cve_id":"CVE-2024-3094","package_name":"xz-utils",
			"severity":"CRITICAL","kev_listed":true,"epss_score":0.97,"priority_tier":"P0",
			"affected_workloads":3}],"pagination":{"total":1,"page":1,"total_pages":1,"has_next":false}}`)
	}))
	defer srv.Close()

	c := NewClient(srv.URL+"/", "tok")
	page, err := c.Vulnerabilities(context.Background(), Query{
		Namespace: "prod", Severity: []string{"CRITICAL", "HIGH"}, Status: []string{"open"},
		SortBy: "priority", KevOnly: true, MinEpss: 0.1, Page: 2, Limit: 100,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"namespace=prod", "severity=CRITICAL", "severity=HIGH", "status=open",
		"sortBy=priority", "kevOnly=true", "minEpss=0.1", "page=2", "limit=100"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q missing %q", gotQuery, want)
		}
	}
	if strings.Contains(gotQuery, "deployedOnly") {
		t.Errorf("unset flag sent: %q", gotQuery)
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("Authorization = %q", gotAuth)
	}

	v := page.Data[0]
	if v.CveID != "CVE-2024-3094" || !v.KevListed || v.PriorityTier != "P0" || *v.EpssScore != 0.97 {
		t.Errorf("decoded %+v", v)
	}
}

func TestUpdateStatusAndCommentBodies(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
		}
		bodies = append(bodies, b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, "")
	if err := c.UpdateStatus(context.Background(), 1, "triaged"); err != nil {
		t.Fatal(err)
	}
	if err := c.AddComment(context.Background(), 1, "mitigated by netpol"); err != nil {
		t.Fatal(err)
	}
	if bodies[0]["status"] != "triaged" || bodies[0]["apply_to_all"] != false {
		t.Errorf("status body = %v", bodies[0])
	}
	if bodies[1]["body"] != "mitigated by netpol" {
		t.Errorf("comment body = %v", bodies[1])
	}
}

func TestLoginPageIsReportedAsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<html><title>Log In</title></html>")
	}))
	defer srv.Close()

	_, err := NewClient(srv.URL, "").NamespacePriority(context.Background())
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Status != 403 || !strings.Contains(apiErr.Message, "login page") {
		t.Fatalf("err = %v", err)
	}
}
