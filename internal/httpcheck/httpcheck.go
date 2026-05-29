package httpcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"catraca-discovery/internal/model"
)

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
var linkRe = regexp.MustCompile(`(?is)\s(?:href|src)=["']([^"']+)["']`)
var formRe = regexp.MustCompile(`(?is)<form[^>]*>`)
var actionRe = regexp.MustCompile(`(?is)\saction=["']([^"']+)["']`)
var methodRe = regexp.MustCompile(`(?is)\smethod=["']([^"']+)["']`)

func Check(ctx context.Context, ip string, port int, timeout time.Duration) model.HTTPResult {
	scheme := "http"
	if port == 443 {
		scheme = "https"
	}
	url := scheme + "://" + net.JoinHostPort(ip, strconv.Itoa(port)) + "/"
	result := model.HTTPResult{Port: port, Scheme: scheme, URL: url}

	var redirect string
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext:     (&net.Dialer{Timeout: timeout}).DialContext,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			redirect = req.URL.String()
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	req.Header.Set("User-Agent", "catraca-discovery/1.0 defensive-audit")
	resp, err := client.Do(req)
	if err != nil {
		result.Error = err.Error()
		if scheme == "https" {
			result.TLS = inspectTLS(ip, port, timeout)
		}
		return result
	}
	defer resp.Body.Close()

	result.StatusCode = resp.StatusCode
	result.Server = resp.Header.Get("Server")
	result.RedirectURL = redirect
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	bodyText := string(body)
	result.Title = extractTitle(bodyText)
	result.Endpoints = append(result.Endpoints, extractAdvertisedEndpoints(bodyText, url)...)
	result.Endpoints = append(result.Endpoints, checkOptions(ctx, client, url)...)
	result.Endpoints = uniqueEndpoints(result.Endpoints)
	if scheme == "https" {
		result.TLS = inspectTLS(ip, port, timeout)
	}
	return result
}

func extractAdvertisedEndpoints(html string, baseURL string) []model.EndpointInfo {
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	var endpoints []model.EndpointInfo
	for _, match := range linkRe.FindAllStringSubmatch(html, -1) {
		if len(match) < 2 {
			continue
		}
		if path := safeSameOriginPath(base, match[1]); path != "" {
			endpoints = append(endpoints, model.EndpointInfo{Method: "GET", Path: path, Source: "html link/src"})
		}
	}
	for _, form := range formRe.FindAllString(html, -1) {
		action := "/"
		if match := actionRe.FindStringSubmatch(form); len(match) >= 2 {
			action = match[1]
		}
		method := "GET"
		if match := methodRe.FindStringSubmatch(form); len(match) >= 2 {
			method = strings.ToUpper(strings.TrimSpace(match[1]))
		}
		if method != "GET" && method != "POST" {
			method = "FORM"
		}
		if path := safeSameOriginPath(base, action); path != "" {
			endpoints = append(endpoints, model.EndpointInfo{Method: method, Path: path, Source: "html form"})
		}
	}
	return endpoints
}

func checkOptions(ctx context.Context, client *http.Client, target string) []model.EndpointInfo {
	req, err := http.NewRequestWithContext(ctx, http.MethodOptions, target, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "catraca-discovery/1.0 defensive-audit")
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	allow := resp.Header.Get("Allow")
	if strings.TrimSpace(allow) == "" {
		return nil
	}
	var endpoints []model.EndpointInfo
	for _, method := range strings.Split(allow, ",") {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			continue
		}
		endpoints = append(endpoints, model.EndpointInfo{Method: method, Path: "/", Source: "OPTIONS Allow"})
	}
	return endpoints
}

func safeSameOriginPath(base *url.URL, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "mailto:") || strings.HasPrefix(lower, "tel:") || strings.HasPrefix(lower, "data:") {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	resolved := base.ResolveReference(parsed)
	if resolved.Host != base.Host {
		return ""
	}
	path := resolved.EscapedPath()
	if path == "" {
		path = "/"
	}
	return path
}

func uniqueEndpoints(items []model.EndpointInfo) []model.EndpointInfo {
	seen := map[string]bool{}
	var out []model.EndpointInfo
	for _, item := range items {
		key := item.Method + "|" + item.Path + "|" + item.Source
		if item.Path == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, item)
	}
	return out
}

func IsHTTPPort(port int) bool {
	switch port {
	case 80, 443, 8000, 8080, 5000:
		return true
	default:
		return false
	}
}

func extractTitle(html string) string {
	match := titleRe.FindStringSubmatch(html)
	if len(match) < 2 {
		return ""
	}
	title := strings.Join(strings.Fields(match[1]), " ")
	replacer := strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&#39;", "'")
	return replacer.Replace(title)
}

func inspectTLS(ip string, port int, timeout time.Duration) *model.TLSInfo {
	info := &model.TLSInfo{}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         ip,
	})
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer conn.Close()

	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		info.Error = "certificado nao apresentado"
		return info
	}
	cert := certs[0]
	info.Subject = cert.Subject.String()
	info.DNSNames = cert.DNSNames
	info.NotAfter = cert.NotAfter
	info.Expired = time.Now().After(cert.NotAfter)
	info.SelfSigned = cert.CheckSignatureFrom(cert) == nil

	roots, _ := x509.SystemCertPool()
	opts := x509.VerifyOptions{DNSName: ip, Roots: roots, CurrentTime: time.Now()}
	if _, err := cert.Verify(opts); err != nil {
		info.Valid = false
		info.Error = err.Error()
	} else {
		info.Valid = true
	}
	return info
}
