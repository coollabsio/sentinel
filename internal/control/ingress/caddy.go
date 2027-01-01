package ingress

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/coollabsio/sentinel/internal/control/host"
)

const (
	// CaddyVersion is the tested Caddy release. Coolify must request
	// exactly this version.
	CaddyVersion = "v2.11.7"
	// SHA-512 of caddy_2.11.7_linux_amd64.tar.gz and
	// caddy_2.11.7_linux_arm64.tar.gz, from
	// https://github.com/caddyserver/caddy/releases/download/v2.11.7/caddy_2.11.7_checksums.txt.
	caddySHA512LinuxAmd64 = "a7a433a1b133efc3c8d10eb0b99d52a24b5ef5c322dc77f5282182b1c0402139ab83f3a99f0c52409df77d20123fb0b523edad8a66d8f5e49136197bf61ef0e7"
	caddySHA512LinuxArm64 = "3db36ba90c7a6e8dda40ee3dd71fa08844c76b5fb08f61b31e5e78d2ed38e71c51dc7baed875e50d1ca1279196e84302967237386ae87c91ae9f2aaceada682e"

	// configFile is outside /etc/coolify, which is root-only: the
	// unprivileged Caddy user reads it when it starts.
	configFile       = "etc/coolify-ingress/caddy.json"
	configDir        = "etc/coolify-ingress"
	stateFileName    = "ingress.state"
	adminSocket      = "/run/coolify-ingress/admin.sock"
	caddyBinary      = "/usr/local/bin/caddy"
	caddyVersionFile = "/usr/local/bin/caddy.version"
	ingressUser      = "coolify-ingress"
	ingressHome      = "/var/lib/coolify-ingress"

	invalidOptionsBody = "The proxy options of this route are invalid\n"
)

// The error pages are the rendered Coolify view resources/views/proxy/error-page.blade.php
// (status 404 and 503), so a cluster shows the same pages as the v4 proxy.
// The default maintenance page is the rendered view
// resources/views/proxy/maintenance-page.blade.php. A script on each page
// shows the requested host. When a view changes, render it again (php artisan
// tinker --execute 'echo view("proxy.maintenance-page")->render();') and
// replace its file.
var (
	//go:embed errorpages/404.html
	notFoundPage string
	//go:embed errorpages/503.html
	unavailablePage string
	//go:embed errorpages/maintenance.html
	maintenancePage string
)

// errorPage sends an error page. Caddy replaces known placeholders in the
// body; the pages contain none. A maintenance page, which a user can write,
// goes through maintenanceResponse, which escapes them.
func errorPage(status int, page string) obj {
	return obj{
		"handler":     "static_response",
		"status_code": status,
		"headers": obj{
			"Cache-Control": []any{"no-store"},
			"Content-Type":  []any{"text/html; charset=utf-8"},
		},
		"body": page,
	}
}

// httpError makes Caddy handle the request as an error with status, so the
// error routes of the server send the page once for all routes.
func httpError(status int) obj {
	return obj{"handler": "error", "status_code": status}
}

// errorRoutes send the 404 page for a request that no route serves, and the
// 503 page when a route has no live upstream or reverse_proxy cannot reach
// one (502, 503, 504). Other errors, for example 401 of basic auth, keep
// their status and an empty body.
func errorRoutes() obj {
	return obj{"routes": []any{
		obj{
			"match":    []any{obj{"expression": "{http.error.status_code} == 404"}},
			"handle":   []any{errorPage(404, notFoundPage)},
			"terminal": true,
		},
		obj{
			"match":    []any{obj{"expression": "{http.error.status_code} in [502, 503, 504]"}},
			"handle":   []any{errorPage(503, unavailablePage)},
			"terminal": true,
		},
	}}
}

func staticResponse(status int, body string) obj {
	return obj{
		"handler":     "static_response",
		"status_code": status,
		"headers":     obj{"Content-Type": []any{"text/plain; charset=utf-8"}},
		"body":        body,
	}
}

func redirect(temporary bool, location string) obj {
	status := 308
	if temporary {
		status = 307
	}
	return obj{
		"handler":     "static_response",
		"status_code": status,
		"headers":     obj{"Location": []any{location}},
	}
}

type upstream struct {
	remote  bool
	address string
}

// hostRoutes are the Caddy routes of one host and the first route, which
// speaks for the HTTP settings of the host.
type hostRoutes struct {
	first  storedRoute
	routes []any
}

// renderCaddyConfig renders the complete Caddy JSON configuration. The
// output is deterministic: routes are sorted by host and then longest path
// first, and upstreams list this Node's endpoints first, then the others,
// each by address. Requests go to the upstreams in turn, so every replica of
// a workload gets traffic, also a replica on a Node without ingress.
//
// Port 80 answers ACME challenges first. A host with a loaded certificate is
// served on 443 and redirected there from 80 unless it allows HTTP; other
// hosts stay on 80. reverse_proxy passes the client's Host header through.
func renderCaddyConfig(routes []storedRoute, endpoints []liveEndpoint, localNodeIP string, challenges []challenge, certificates []loadedCertificate) []byte {
	return renderCaddyConfigTrusting(routes, endpoints, localNodeIP, challenges, certificates, nil)
}

// renderCaddyConfigTrusting renders the configuration; both servers take the
// client address from X-Forwarded-For when the request comes from one of the
// trusted forwarding addresses (decision 0041 of Coolify).
func renderCaddyConfigTrusting(routes []storedRoute, endpoints []liveEndpoint, localNodeIP string, challenges []challenge, certificates []loadedCertificate, trustedForwards []string) []byte {
	upstreams := map[[2]string][]upstream{}
	for _, endpoint := range endpoints {
		key := [2]string{endpoint.namespace, endpoint.workloadID}
		upstreams[key] = append(upstreams[key], upstream{
			remote:  endpoint.ownerNodeIP != localNodeIP,
			address: endpoint.containerIP.String(),
		})
	}
	for key, addresses := range upstreams {
		slices.SortFunc(addresses, func(a, b upstream) int {
			if a.remote != b.remote {
				if a.remote {
					return 1
				}
				return -1
			}
			return compareIPv4(a.address, b.address)
		})
		upstreams[key] = slices.CompactFunc(addresses, func(a, b upstream) bool { return a.address == b.address })
	}

	ipMatcher := "remote_ip"
	if len(trustedForwards) > 0 {
		ipMatcher = "client_ip"
	}
	secure := map[string]bool{}
	for _, certificate := range certificates {
		secure[certificate.host] = true
	}
	// Per host, the longest path first, so the catch-all "" route comes last.
	sorted := slices.Clone(routes)
	slices.SortStableFunc(sorted, func(a, b storedRoute) int {
		return cmp.Or(strings.Compare(a.host, b.host), cmp.Compare(len(b.path), len(a.path)), strings.Compare(a.path, b.path))
	})
	sorted = slices.CompactFunc(sorted, func(a, b storedRoute) bool { return a.host == b.host && a.path == b.path })

	hosts := map[string]*hostRoutes{}
	add := func(route storedRoute, caddyRoute obj) {
		entry := hosts[route.host]
		if entry == nil {
			entry = &hostRoutes{first: route}
			hosts[route.host] = entry
		}
		entry.routes = append(entry.routes, caddyRoute)
	}
	for _, route := range sorted {
		matcher := obj{"host": []any{route.host}}
		if route.path != "" {
			matcher["path"] = []any{route.path, route.path + "/*"}
		}
		var handle []any
		if route.redirectHost == "" {
			// A route whose stored options do not parse is not served
			// without them.
			options, err := parseStoredOptions(route.options)
			if err != nil {
				add(route, obj{
					"match":    []any{matcher},
					"handle":   []any{staticResponse(503, invalidOptionsBody)},
					"terminal": true,
				})
				continue
			}
			handle = append(handle, options.handlers(route.noindex, ipMatcher)...)
			// Maintenance wins over the workload, also one without a live
			// upstream.
			if options.maintenance {
				handle = append(handle, options.maintenanceResponse())
				add(route, obj{"match": []any{matcher}, "handle": handle, "terminal": true})
				continue
			}
			if route.stripPath && route.path != "" {
				handle = append(handle, obj{"handler": "rewrite", "strip_path_prefix": route.path})
			}
			var dials []any
			for _, address := range upstreams[[2]string{route.namespace, route.workloadID}] {
				dials = append(dials, obj{"dial": fmt.Sprintf("%s:%d", address.address, route.port)})
			}
			// A stopped or not yet deployed workload keeps its route, so
			// its host answers 503, not 404.
			if len(dials) == 0 {
				handle = append(handle, httpError(503))
			} else {
				proxy := obj{
					"handler":   "reverse_proxy",
					"upstreams": dials,
					"load_balancing": obj{
						"selection_policy": options.selectionPolicy(),
						"try_duration":     "5s",
						"try_interval":     "250ms",
					},
				}
				// One failed request takes an upstream out for
				// fail_duration, so the next request goes to another one. A
				// single upstream has no other one: without the check, Caddy
				// dials it again until try_duration, for example while its
				// container restarts.
				if len(dials) > 1 {
					proxy["health_checks"] = obj{"passive": obj{"fail_duration": "5s", "max_fails": 1}}
					// The address of a server that lost its power does not
					// answer. Caddy waits 3 s for it by default, and each
					// request to it waits again after fail_duration.
					proxy["transport"] = obj{"protocol": "http", "dial_timeout": "1s"}
				}
				handle = append(handle, proxy)
			}
		} else {
			scheme := "http"
			if secure[route.redirectHost] {
				scheme = "https"
			}
			handle = append(handle, redirect(route.temporaryRedirect, scheme+"://"+route.redirectHost+"{http.request.uri}"))
		}
		add(route, obj{"match": []any{matcher}, "handle": handle, "terminal": true})
	}
	notFound := func() obj {
		return obj{"handle": []any{httpError(404)}, "terminal": true}
	}

	sortedChallenges := slices.Clone(challenges)
	slices.SortFunc(sortedChallenges, compareChallenges)
	plain := []any{}
	for _, c := range sortedChallenges {
		plain = append(plain, obj{
			"match": []any{obj{
				"host": []any{c.host},
				"path": []any{"/.well-known/acme-challenge/" + c.token},
			}},
			"handle":   []any{staticResponse(200, c.keyAuthorization)},
			"terminal": true,
		})
	}
	hostNames := slices.Sorted(maps.Keys(hosts))
	// Validation gives every route of a host the same HTTP settings, so the
	// first route speaks for the host.
	for _, name := range hostNames {
		entry := hosts[name]
		if secure[name] && !entry.first.allowHTTP {
			plain = append(plain, obj{
				"match":    []any{obj{"host": []any{name}}},
				"handle":   []any{redirect(entry.first.temporaryRedirect, "https://{http.request.host}{http.request.uri}")},
				"terminal": true,
			})
		} else {
			plain = append(plain, entry.routes...)
		}
	}
	plain = append(plain, notFound())
	servers := obj{
		"ingress": obj{
			"listen":          []any{":80"},
			"automatic_https": obj{"disable": true},
			"routes":          plain,
			"errors":          errorRoutes(),
		},
	}
	apps := obj{}
	if len(certificates) > 0 {
		encrypted := []any{}
		for _, name := range hostNames {
			if secure[name] {
				encrypted = append(encrypted, hosts[name].routes...)
			}
		}
		encrypted = append(encrypted, notFound())
		servers["ingress_tls"] = obj{
			"listen":                  []any{":443"},
			"protocols":               []any{"h1", "h2"},
			"automatic_https":         obj{"disable": true},
			"tls_connection_policies": []any{obj{}},
			"routes":                  encrypted,
			"errors":                  errorRoutes(),
		}
		loaded := slices.Clone(certificates)
		slices.SortFunc(loaded, compareLoaded)
		files := []any{}
		for _, certificate := range loaded {
			files = append(files, obj{
				"certificate": certificate.certificateFile,
				"key":         certificate.keyFile,
				"tags":        []any{certificate.fingerprint},
			})
		}
		apps["tls"] = obj{"certificates": obj{"load_files": files}}
	}
	if len(trustedForwards) > 0 {
		for _, server := range servers {
			server.(obj)["trusted_proxies"] = obj{"source": "static", "ranges": anyStrings(trustedForwards)}
			server.(obj)["client_ip_headers"] = []any{"X-Forwarded-For"}
		}
	}
	apps["http"] = obj{"servers": servers}

	config := obj{
		"admin": obj{
			"listen": "unix/" + adminSocket,
			"config": obj{"persist": false},
		},
		"apps": apps,
	}
	return append(prettyJSON(config), '\n')
}

// compareIPv4 orders dotted IPv4 texts by address.
func compareIPv4(a, b string) int {
	left, _ := host.ParseIPv4(a)
	right, _ := host.ParseIPv4(b)
	return left.Compare(right)
}

// bootstrapConfig is the configuration Caddy starts with before the first
// render: no routes.
func bootstrapConfig() []byte {
	return renderCaddyConfig(nil, nil, "", nil, nil)
}

// UnitText is the systemd unit of the Caddy ingress.
func UnitText() string {
	return "[Unit]\nDescription=Coolify HTTP ingress\nAfter=network-online.target\nWants=network-online.target\nStartLimitIntervalSec=0\n[Service]\nExecStart=" + caddyBinary + " run --config /" + configFile + "\nUser=" + ingressUser + "\nGroup=" + ingressUser + "\nEnvironment=HOME=" + ingressHome + " XDG_CONFIG_HOME=" + ingressHome + " XDG_DATA_HOME=" + ingressHome + "\nAmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE\nNoNewPrivileges=true\nPrivateTmp=true\nProtectSystem=strict\nProtectHome=true\nStateDirectory=coolify-ingress\nRuntimeDirectory=coolify-ingress\nReadWritePaths=" + ingressHome + " /run/coolify-ingress\nLimitNOFILE=1048576\nRestart=always\nRestartSec=2s\n[Install]\nWantedBy=multi-user.target\n"
}

func caddyDownload(architecture string) (url, checksum string, err error) {
	var target string
	switch strings.TrimSpace(architecture) {
	case "x86_64":
		target, checksum = "amd64", caddySHA512LinuxAmd64
	case "aarch64":
		target, checksum = "arm64", caddySHA512LinuxArm64
	default:
		return "", "", errors.New("The host architecture is not supported by Caddy.")
	}
	version := strings.TrimPrefix(CaddyVersion, "v")
	return fmt.Sprintf("https://github.com/caddyserver/caddy/releases/download/%s/caddy_%s_linux_%s.tar.gz", CaddyVersion, version, target), checksum, nil
}
