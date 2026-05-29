package model

import "time"

type InterfaceInfo struct {
	Name      string `json:"name"`
	Hardware  string `json:"hardware,omitempty"`
	IP        string `json:"ip"`
	Mask      string `json:"mask"`
	Gateway   string `json:"gateway,omitempty"`
	CIDR      string `json:"cidr"`
	IsDefault bool   `json:"isDefault"`
}

type ARPEntry struct {
	IP     string `json:"ip"`
	MAC    string `json:"mac"`
	Vendor string `json:"vendor"`
}

type PortResult struct {
	Port    int    `json:"port"`
	Service string `json:"service"`
	State   string `json:"state"`
	Error   string `json:"error,omitempty"`
}

type TLSInfo struct {
	Valid      bool      `json:"valid"`
	Expired    bool      `json:"expired"`
	SelfSigned bool      `json:"selfSigned"`
	Subject    string    `json:"subject,omitempty"`
	DNSNames   []string  `json:"dnsNames,omitempty"`
	NotAfter   time.Time `json:"notAfter,omitempty"`
	Error      string    `json:"error,omitempty"`
}

type HTTPResult struct {
	Port        int            `json:"port"`
	Scheme      string         `json:"scheme"`
	URL         string         `json:"url"`
	StatusCode  int            `json:"statusCode,omitempty"`
	Server      string         `json:"server,omitempty"`
	Title       string         `json:"title,omitempty"`
	RedirectURL string         `json:"redirectUrl,omitempty"`
	Endpoints   []EndpointInfo `json:"endpoints,omitempty"`
	TLS         *TLSInfo       `json:"tls,omitempty"`
	Error       string         `json:"error,omitempty"`
}

type EndpointInfo struct {
	Method string `json:"method,omitempty"`
	Path   string `json:"path"`
	Source string `json:"source"`
}

type HostResult struct {
	IP              string       `json:"ip"`
	MAC             string       `json:"mac,omitempty"`
	Vendor          string       `json:"vendor,omitempty"`
	ActiveSources   []string     `json:"activeSources"`
	Ports           []PortResult `json:"ports"`
	HTTP            []HTTPResult `json:"http"`
	Score           int          `json:"score"`
	ScoreReasons    []string     `json:"scoreReasons"`
	Risks           []Risk       `json:"risks"`
	Recommendations []string     `json:"recommendations"`
}

type Risk struct {
	Level       string `json:"level"`
	Description string `json:"description"`
}

type ScanResult struct {
	StartedAt      time.Time         `json:"startedAt"`
	FinishedAt     time.Time         `json:"finishedAt"`
	Scope          string            `json:"scope"`
	Interface      *InterfaceInfo    `json:"interface,omitempty"`
	Network        string            `json:"network"`
	Ports          []int             `json:"ports"`
	Hosts          []HostResult      `json:"hosts"`
	Limitations    []string          `json:"limitations"`
	GeneratedFiles map[string]string `json:"generatedFiles,omitempty"`
}
