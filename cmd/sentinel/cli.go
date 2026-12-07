package main

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/coollabsio/sentinel/internal/version"
)

// The command line is the one clap derived for the Rust binary. Help,
// version and error texts are clap's, byte for byte, for the inputs in
// testdata/cli.json.

const mainHelp = `Collect and push server metrics

Usage: sentinel [COMMAND]

Commands:
  discovery-dns  Serve private workload discovery records from the local Corrosion view
  help           Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
`

// The --bind line ends in clap's padding.
const discoveryDNSHelp = "Serve private workload discovery records from the local Corrosion view\n" +
	"\n" +
	"Usage: sentinel discovery-dns [OPTIONS] --bind <BIND>\n" +
	"\n" +
	"Options:\n" +
	"      --bind <BIND>                          \n" +
	"      --zone <ZONE>                          [default: coolify.internal]\n" +
	"      --corrosion-config <CORROSION_CONFIG>  [default: /etc/corrosion/config.toml]\n" +
	"  -h, --help                                 Print help\n"

const helpHelp = `Print this message or the help of the given subcommand(s)

Usage: sentinel help [COMMAND]...

Arguments:
  [COMMAND]...  Print help for the subcommand(s)
`

const (
	mainUsage         = "sentinel [COMMAND]"
	discoveryDNSUsage = "sentinel discovery-dns [OPTIONS] --bind <BIND>"
	discoveryDNSName  = "discovery-dns"
)

// discoveryDNSArgs are the arguments of the private discovery DNS process.
type discoveryDNSArgs struct {
	bind            netip.AddrPort
	zone            string
	corrosionConfig string
}

// cli is the parsed command line. discoveryDNS is nil for the agent itself.
type cli struct {
	discoveryDNS *discoveryDNSArgs
}

// cliExit ends the process before it starts: help, version, or a usage
// error, with clap's exit code.
type cliExit struct {
	code   int
	stdout string
	stderr string
}

func printed(text string) *cliExit { return &cliExit{stdout: text} }

// usageError is a clap error. usage is "" for the errors clap prints
// without a usage line.
func usageError(message, tip, usage string) *cliExit {
	var b strings.Builder
	b.WriteString("error: " + message + "\n\n")
	if tip != "" {
		b.WriteString("  tip: " + tip + "\n\n")
	}
	if usage != "" {
		b.WriteString("Usage: " + usage + "\n\n")
	}
	b.WriteString("For more information, try '--help'.\n")
	return &cliExit{code: 2, stderr: b.String()}
}

func parseCLI(args []string) (cli, *cliExit) {
	if len(args) == 0 {
		return cli{}, nil
	}
	switch arg := args[0]; {
	case arg == "--":
		if len(args) > 1 {
			return cli{}, unrecognizedSubcommand(args[1])
		}
		return cli{}, nil
	case strings.HasPrefix(arg, "--"):
		name, value, hasValue := strings.Cut(arg[2:], "=")
		switch name {
		case "help", "version":
			if hasValue {
				return cli{}, usageError(fmt.Sprintf("unexpected value '%s' for '--%s' found; no more were expected", value, name), "", "sentinel --"+name)
			}
			if name == "help" {
				return cli{}, printed(mainHelp)
			}
			return cli{}, printed(versionText())
		}
		if similar := didYouMean(name, []string{"help", "version"}); similar != "" {
			return cli{}, usageError(fmt.Sprintf("unexpected argument '--%s' found", name), fmt.Sprintf("a similar argument exists: '--%s'", similar), "sentinel --"+similar)
		}
		return cli{}, usageError(fmt.Sprintf("unexpected argument '--%s' found", name), "", mainUsage)
	case looksLikeFlag(arg):
		switch short := shortFlag(arg); short {
		case "h":
			return cli{}, printed(mainHelp)
		case "V":
			return cli{}, printed(versionText())
		default:
			return cli{}, usageError(fmt.Sprintf("unexpected argument '-%s' found", short), "", mainUsage)
		}
	case arg == discoveryDNSName:
		return parseDiscoveryDNS(args[1:])
	case arg == "help":
		return cli{}, parseHelp(args[1:])
	default:
		return cli{}, unrecognizedSubcommand(arg)
	}
}

// shortFlag is the first flag of a "-abc" cluster; clap acts on it first.
func shortFlag(arg string) string { return string([]rune(arg)[1]) }

func versionText() string { return "sentinel " + version.String() + "\n" }

func unrecognizedSubcommand(name string) *cliExit {
	tip := ""
	if similar := didYouMean(name, []string{discoveryDNSName, "help"}); similar != "" {
		tip = fmt.Sprintf("a similar subcommand exists: '%s'", similar)
	}
	return usageError(fmt.Sprintf("unrecognized subcommand '%s'", name), tip, mainUsage)
}

func parseHelp(args []string) *cliExit {
	if len(args) == 0 {
		return printed(mainHelp)
	}
	switch args[0] {
	case discoveryDNSName:
		if len(args) > 1 {
			return usageError(fmt.Sprintf("unrecognized subcommand '%s'", args[1]), "", discoveryDNSUsage)
		}
		return printed(discoveryDNSHelp)
	case "help":
		return printed(helpHelp)
	}
	return usageError(fmt.Sprintf("unrecognized subcommand '%s'", args[0]), "", mainUsage)
}

// discoveryDNSOption is one value option of discovery-dns, in clap's
// definition order.
type discoveryDNSOption struct {
	name, valueName string
}

var discoveryDNSOptions = []discoveryDNSOption{
	{"bind", "BIND"},
	{"zone", "ZONE"},
	{"corrosion-config", "CORROSION_CONFIG"},
}

func (o discoveryDNSOption) usage() string { return "--" + o.name + " <" + o.valueName + ">" }

func parseDiscoveryDNS(args []string) (cli, *cliExit) {
	parsed := &discoveryDNSArgs{zone: "coolify.internal", corrosionConfig: "/etc/corrosion/config.toml"}
	var used []string
	hasBind := false
	// usageWith is clap's usage for an error about one argument: the
	// required --bind, the options given so far, then that argument.
	usageWith := func(extra string) string {
		parts := []string{"sentinel", discoveryDNSName, discoveryDNSOptions[0].usage()}
		for _, u := range append(used, extra) {
			if u != "" && !contains(parts, u) {
				parts = append(parts, u)
			}
		}
		return strings.Join(parts, " ")
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			if i+1 < len(args) {
				return cli{}, usageError(fmt.Sprintf("unexpected argument '%s' found", args[i+1]), "", discoveryDNSUsage)
			}
		case strings.HasPrefix(arg, "--"):
			name, value, hasValue := strings.Cut(arg[2:], "=")
			if name == "help" {
				if hasValue {
					return cli{}, usageError(fmt.Sprintf("unexpected value '%s' for '--help' found; no more were expected", value), "", usageWith("--help"))
				}
				return cli{}, printed(discoveryDNSHelp)
			}
			option, ok := findOption(name)
			if !ok {
				names := []string{"help"}
				for _, o := range discoveryDNSOptions {
					names = append(names, o.name)
				}
				if similar := didYouMean(name, names); similar != "" {
					suggested := "--help"
					if o, ok := findOption(similar); ok {
						suggested = o.usage()
					}
					return cli{}, usageError(fmt.Sprintf("unexpected argument '--%s' found", name), fmt.Sprintf("a similar argument exists: '--%s'", similar), usageWith(suggested))
				}
				usage := discoveryDNSUsage
				if len(used) > 0 {
					usage = usageWith("")
				}
				return cli{}, usageError(fmt.Sprintf("unexpected argument '--%s' found", name), "", usage)
			}
			if contains(used, option.usage()) {
				return cli{}, usageError(fmt.Sprintf("the argument '%s' cannot be used multiple times", option.usage()), "", discoveryDNSUsage)
			}
			if !hasValue {
				if i+1 >= len(args) || looksLikeFlag(args[i+1]) {
					return cli{}, usageError(fmt.Sprintf("a value is required for '%s' but none was supplied", option.usage()), "", "")
				}
				i++
				value = args[i]
			}
			switch option.name {
			case "bind":
				bind, err := netip.ParseAddrPort(value)
				if err != nil || bind.Addr().Zone() != "" {
					return cli{}, usageError(fmt.Sprintf("invalid value '%s' for '%s': invalid socket address syntax", value, option.usage()), "", "")
				}
				parsed.bind, hasBind = bind, true
			case "zone":
				parsed.zone = value
			case "corrosion-config":
				parsed.corrosionConfig = value
			}
			used = append(used, option.usage())
		case looksLikeFlag(arg):
			if short := shortFlag(arg); short != "h" {
				return cli{}, usageError(fmt.Sprintf("unexpected argument '-%s' found", short), "", discoveryDNSUsage)
			}
			return cli{}, printed(discoveryDNSHelp)
		default:
			return cli{}, usageError(fmt.Sprintf("unexpected argument '%s' found", arg), "", discoveryDNSUsage)
		}
	}
	if !hasBind {
		return cli{}, usageError("the following required arguments were not provided:\n  "+discoveryDNSOptions[0].usage(), "", usageWith(""))
	}
	return cli{discoveryDNS: parsed}, nil
}

func findOption(name string) (discoveryDNSOption, bool) {
	for _, o := range discoveryDNSOptions {
		if o.name == name {
			return o, true
		}
	}
	return discoveryDNSOption{}, false
}

func looksLikeFlag(arg string) bool { return len(arg) > 1 && arg[0] == '-' }

func contains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

// didYouMean is clap's suggestion: the candidate with the highest Jaro
// similarity above 0.7, the last one on a tie.
func didYouMean(value string, candidates []string) string {
	best, bestScore := "", 0.7
	for _, candidate := range candidates {
		if score := jaro(value, candidate); score > bestScore || (score == bestScore && best != "") {
			best, bestScore = candidate, score
		}
	}
	return best
}

// jaro is strsim::jaro.
func jaro(a, b string) float64 {
	ar, br := []rune(a), []rune(b)
	switch {
	case len(ar) == 0 && len(br) == 0:
		return 1
	case len(ar) == 0 || len(br) == 0:
		return 0
	case len(ar) == 1 && len(br) == 1:
		if ar[0] == br[0] {
			return 1
		}
		return 0
	}
	searchRange := max(len(ar), len(br))/2 - 1
	consumed := make([]bool, len(br))
	var matches, transpositions float64
	matchIndex := 0
	for i, ac := range ar {
		minBound := max(0, i-searchRange)
		maxBound := min(len(br)-1, i+searchRange)
		for j := minBound; j <= maxBound; j++ {
			if ac == br[j] && !consumed[j] {
				consumed[j] = true
				matches++
				if j < matchIndex {
					transpositions++
				}
				matchIndex = j
				break
			}
		}
	}
	if matches == 0 {
		return 0
	}
	return (1.0 / 3.0) * (matches/float64(len(ar)) + matches/float64(len(br)) + (matches-transpositions)/matches)
}
