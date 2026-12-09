package abi

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
)

type httpRequest struct {
	Method string      `json:"method"`
	URL    string      `json:"url"`
	Header http.Header `json:"header"`
	Body   []byte      `json:"body"`
}
type httpResponse struct {
	StatusCode int         `json:"status_code"`
	Header     http.Header `json:"header"`
	Body       []byte      `json:"body"`
}

// NewRoundTripper delegates a single HTTP exchange to http.round_trip. The
// host must return redirects as responses so the caller controls whether to
// follow them. Request and response bodies are transferred in full.
func NewRoundTripper(host HostFunc) http.RoundTripper { return httpProxy{host} }

type httpProxy struct{ host HostFunc }

func (p httpProxy) RoundTrip(request *http.Request) (*http.Response, error) {
	if request == nil {
		return nil, fmt.Errorf("abi: nil HTTP request")
	}
	var body []byte
	if request.Body != nil {
		var err error
		body, err = io.ReadAll(request.Body)
		err = errors.Join(err, request.Body.Close())
		if err != nil {
			return nil, fmt.Errorf("abi: read HTTP body: %w", err)
		}
	}
	if request.URL == nil {
		return nil, fmt.Errorf("abi: nil HTTP URL")
	}
	var out httpResponse
	if err := p.host.invoke(request.Context(), "http.round_trip", httpRequest{Method: request.Method, URL: request.URL.String(), Header: request.Header, Body: body}, &out); err != nil {
		return nil, err
	}
	if out.StatusCode < 100 || out.StatusCode > 599 {
		return nil, fmt.Errorf("abi: HTTP status %d outside 100..599", out.StatusCode)
	}
	header := make(http.Header, len(out.Header))
	for name, values := range out.Header {
		name = http.CanonicalHeaderKey(name)
		header[name] = append(header[name], values...)
	}
	return &http.Response{StatusCode: out.StatusCode, Status: fmt.Sprintf("%d %s", out.StatusCode, http.StatusText(out.StatusCode)), Header: header, Body: io.NopCloser(bytes.NewReader(out.Body)), ContentLength: int64(len(out.Body)), Request: request, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1}, nil
}
