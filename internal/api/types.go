package api

import "time"

var Statuses = []string{"open", "triaged", "accepted_risk", "false_positive", "resolved"}

var Severities = []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}

var SortKeys = []string{"priority", "severity", "epss", "cve_id", "first_detected", "last_seen"}

type NamespacePriority struct {
	Namespace string `json:"namespace"`
	P0        int64  `json:"p0"`
	P1        int64  `json:"p1"`
	P2        int64  `json:"p2"`
	P3        int64  `json:"p3"`
}

type Vulnerability struct {
	ID                int64            `json:"id"`
	CveID             string           `json:"cve_id"`
	PackageName       string           `json:"package_name"`
	PackageVersion    string           `json:"package_version"`
	Severity          string           `json:"severity"`
	Title             string           `json:"title"`
	CvssV3Score       *float64         `json:"cvss_v3_score"`
	KevListed         bool             `json:"kev_listed"`
	EpssScore         *float64         `json:"epss_score"`
	AffectedWorkloads int64            `json:"affected_workloads"`
	Namespaces        string           `json:"namespaces"`
	Status            string           `json:"status"`
	StatusCounts      map[string]int64 `json:"status_counts"`
	PriorityTier      string           `json:"priority_tier"`
	LastSeen          *time.Time       `json:"last_seen"`
}

type Pagination struct {
	Total      int64 `json:"total"`
	Page       int   `json:"page"`
	TotalPages int   `json:"total_pages"`
	HasNext    bool  `json:"has_next"`
}

type VulnerabilityPage struct {
	Data       []Vulnerability `json:"data"`
	Pagination Pagination      `json:"pagination"`
}

type VulnerabilityDetail struct {
	ID                int64            `json:"id"`
	CveID             string           `json:"cve_id"`
	PackageName       string           `json:"package_name"`
	PackageVersion    string           `json:"package_version"`
	FixedVersion      string           `json:"fixed_version"`
	Severity          string           `json:"severity"`
	Title             string           `json:"title"`
	Description       string           `json:"description"`
	PrimaryURL        string           `json:"primary_url"`
	CvssV3Score       *float64         `json:"cvss_v3_score"`
	CvssV3Vector      string           `json:"cvss_v3_vector"`
	KevListed         bool             `json:"kev_listed"`
	EpssScore         *float64         `json:"epss_score"`
	EpssPercentile    *float64         `json:"epss_percentile"`
	FirstDetected     *time.Time       `json:"first_detected"`
	LastSeen          *time.Time       `json:"last_seen"`
	AffectedWorkloads int64            `json:"affected_workloads"`
	Status            string           `json:"status"`
	StatusCounts      map[string]int64 `json:"status_counts"`
	Workloads         []Workload       `json:"workloads"`
}

type Workload struct {
	ID         int64  `json:"id"`
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	ImageNames string `json:"image_names"`
	Status     string `json:"status"`
}

type Comment struct {
	ID          int64     `json:"id"`
	Body        string    `json:"body"`
	CommentType string    `json:"comment_type"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

type Query struct {
	Namespace    string
	Search       string
	Severity     []string
	Status       []string
	SortBy       string
	KevOnly      bool
	DeployedOnly bool
	FixableOnly  bool
	MinEpss      float64
	Page         int
	Limit        int
}

type Me struct {
	Authenticated bool `json:"authenticated"`
	User          *struct {
		Username string `json:"username"`
	} `json:"user"`
}
