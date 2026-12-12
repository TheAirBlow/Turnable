package common

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/theairblow/turnable/pkg/flags"
)

// init registers the HTTP proxy flags
func init() {
	flags.Register(flags.Def{
		Key:         "http_proxy",
		Kind:        flags.KindString,
		Default:     "",
		Description: "proxy URL for every HTTP(S) request (http, https, socks5, socks5h), the environment proxy is used when unset",
	})
	flags.Register(flags.Def{
		Key:         "http_proxy_insecure",
		Kind:        flags.KindBool,
		Default:     "false",
		Description: "skip TLS certificate verification while http_proxy is set, for proxies that intercept TLS",
	})
}

// ProxyFor returns the proxy a request to target goes through, nil for a direct connection
func ProxyFor(target *url.URL) (*url.URL, error) {
	raw := strings.TrimSpace(flags.String("http_proxy"))
	if raw == "" {
		return http.ProxyFromEnvironment(&http.Request{URL: target})
	}

	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid http_proxy: %w", err)
	}

	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("invalid http_proxy: unsupported scheme %q, use http, https, socks5 or socks5h", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid http_proxy: %q has no host", raw)
	}

	return u, nil
}

// HTTPProxy is the Proxy function of every net/http transport in the project
func HTTPProxy(req *http.Request) (*url.URL, error) {
	return ProxyFor(req.URL)
}

// ProxyTLSConfig returns a TLS config that skips certificate verification only while http_proxy and http_proxy_insecure are both set
func ProxyTLSConfig() *tls.Config {
	return &tls.Config{
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if flags.Bool("http_proxy_insecure") && strings.TrimSpace(flags.String("http_proxy")) != "" {
				return nil
			}

			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}

			opts := x509.VerifyOptions{DNSName: cs.ServerName, Intermediates: x509.NewCertPool()}
			for _, cert := range cs.PeerCertificates[1:] {
				opts.Intermediates.AddCert(cert)
			}
			_, err := cs.PeerCertificates[0].Verify(opts)
			return err
		},
	}
}
