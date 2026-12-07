// Package woothee is a port of the Rust woothee crate 0.13.0 user-agent
// parser. Its output matches the Rust crate field for field; see
// testdata/rust_corpus.jsonl.gz.
//
// Rust regex is Unicode-aware by default, so every `\d` of the Rust source is
// written `\p{Nd}` here.
package woothee

import (
	"regexp"
	"strings"
)

const valueUnknown = "UNKNOWN"

type Result struct {
	Name, Category, OS, OSVersion, BrowserType, Version, Vendor string
}

var (
	rxChrome            = regexp.MustCompile(`(?:Chrome|CrMo|CriOS)/([.0-9]+)`)
	rxDocomoVersion     = regexp.MustCompile(`DoCoMo/[.0-9]+[ /]([^- /;()"']+)`)
	rxVivaldi           = regexp.MustCompile(`Vivaldi/([.0-9]+)`)
	rxFirefox           = regexp.MustCompile(`Firefox/([.0-9]+)`)
	rxFirefoxOS         = regexp.MustCompile(`^Mozilla/[.0-9]+ \((?:Mobile|Tablet);(?:.*;)? rv:([.0-9]+)\) Gecko/[.0-9]+ Firefox/[.0-9]+$`)
	rxFirefoxIOS        = regexp.MustCompile(`FxiOS/([.0-9]+)`)
	rxFomaVersion       = regexp.MustCompile(`\(([^;)]+);FOMA;`)
	rxJig               = regexp.MustCompile(`jig browser[^;]+; ([^);]+)`)
	rxKDDI              = regexp.MustCompile(`KDDI-([^- /;()"']+)`)
	rxMaybeRSS          = regexp.MustCompile(`(?i)rss(?:reader|bar|[-_ /;()]|[ +]*/)`)
	rxMaybeCrawler      = regexp.MustCompile(`(?i)(?:bot|crawler|spider)(?:[-_ ./;@()]|$)`)
	rxMaybeFeedParser   = regexp.MustCompile(`(?i)(?:feed|web) ?parser`)
	rxMaybeWatchdog     = regexp.MustCompile(`(?i)watch ?dog`)
	rxHeadlineReader    = regexp.MustCompile(`(?i)headline-reader`)
	rxMSEdge            = regexp.MustCompile(`(?:Edge|Edg|EdgiOS|EdgA)/([.0-9]+)`)
	rxMSIE              = regexp.MustCompile(`MSIE ([.0-9]+);`)
	rxVersion           = regexp.MustCompile(`Version/([.0-9]+)`)
	rxOperaVersion      = regexp.MustCompile(`Opera[/ ]([.0-9]+)`)
	rxOPR               = regexp.MustCompile(`OPR/([.0-9]+)`)
	rxGSAVersion        = regexp.MustCompile(`GSA/([.0-9]+)`)
	rxSoftbank          = regexp.MustCompile(`(?:SoftBank|Vodafone|J-PHONE)/[.0-9]+/([^ /;()]+)`)
	rxTrident           = regexp.MustCompile(`Trident/([.0-9]+);`)
	rxTridentVersion    = regexp.MustCompile(` rv:([.0-9]+)`)
	rxIEMobile          = regexp.MustCompile(`IEMobile/([.0-9]+);`)
	rxWillcom           = regexp.MustCompile(`(?:WILLCOM|DDIPOCKET);[^/]+/([^ /;()]+)`)
	rxWindowsVersion    = regexp.MustCompile(`Windows ([ .a-zA-Z0-9]+)[;\\)]`)
	rxWinPhone          = regexp.MustCompile(`^Phone(?: OS)? ([.0-9]+)`)
	rxWebview           = regexp.MustCompile(`iP(hone;|ad;|od) .*like Mac OS X`)
	rxPPCOSVersion      = regexp.MustCompile(`rv:(\p{Nd}+\.\p{Nd}+\.\p{Nd}+)`)
	rxFreeBSDOSVersion  = regexp.MustCompile(`FreeBSD ([^;\)]+);`)
	rxChromeOSVersion   = regexp.MustCompile(`CrOS ([^\)]+)\)`)
	rxAndroidOSVersion  = regexp.MustCompile(`Android[- ](\p{Nd}+(?:\.\p{Nd}+(?:\.\p{Nd}+)?)?)`)
	rxPSPOSVersion      = regexp.MustCompile(`PSP \(PlayStation Portable\); ([.0-9]+)\)`)
	rxPS3OSVersion      = regexp.MustCompile(`PLAYSTATION 3;? ([.0-9]+)\)`)
	rxPSVitaOSVersion   = regexp.MustCompile(`PlayStation Vita ([.0-9]+)\)`)
	rxPS4OSVersion      = regexp.MustCompile(`PlayStation 4 ([.0-9]+)\)`)
	rxBlackBerry10OSVer = regexp.MustCompile(`BB10(?:.+)Version/([.0-9]+) `)
	rxBlackBerryOSVer   = regexp.MustCompile(`BlackBerry(?:\p{Nd}+)/([.0-9]+) `)
	rxIPhoneOSVersion   = regexp.MustCompile(`; CPU(?: iPhone)? OS (\p{Nd}+_\p{Nd}+(?:_\p{Nd}+)?) like Mac OS X`)
	rxOSXOSVersion      = regexp.MustCompile(`Mac OS X (10[._]\p{Nd}+(?:[._]\p{Nd}+)?)(?:\)|;)`)
	rxHTTPClient        = regexp.MustCompile(`^(?:Apache-HttpClient/|Jakarta Commons-HttpClient/|Java/)`)
	rxHTTPClientOther   = regexp.MustCompile(`[- ]HttpClient(/|$)`)
	rxPHP               = regexp.MustCompile(`^(?:PHP|WordPress|CakePHP|PukiWiki|PECL::HTTP)(?:/| |$)`)
	rxPEAR              = regexp.MustCompile(`(?:PEAR HTTP_Request|HTTP_Request)(?: class|2)`)
	rxMaybeCrawlerOther = regexp.MustCompile(`(?:Rome Client |UnwindFetchor/|ia_archiver |Summify |PostRank/)`)
	rxSamsungBrowser    = regexp.MustCompile(`SamsungBrowser/([.0-9]+)`)
	rxSleipnirVersion   = regexp.MustCompile(`Sleipnir/([.0-9]+)`)
	rxYaBrowserVersion  = regexp.MustCompile(`YaBrowser/(\p{Nd}+\.\p{Nd}+\.\p{Nd}+\.\p{Nd}+)`)
)

// Parse mirrors woothee::parser::Parser::new().parse(agent): ok=false where
// Rust returns None.
func Parse(agent string) (Result, bool) {
	r := Result{
		Name:        valueUnknown,
		Category:    valueUnknown,
		OS:          valueUnknown,
		OSVersion:   valueUnknown,
		BrowserType: valueUnknown,
		Version:     valueUnknown,
		Vendor:      valueUnknown,
	}
	if agent == "" || agent == "-" {
		return r, true
	}
	if tryCrawler(agent, &r) {
		return r, true
	}
	if tryBrowser(agent, &r) {
		tryOS(agent, &r)
		return r, true
	}
	if tryMobilephone(agent, &r) || tryAppliance(agent, &r) || tryMisc(agent, &r) ||
		tryOS(agent, &r) || tryRareCases(agent, &r) {
		return r, true
	}
	return Result{}, false
}

// populateWith copies the non-empty fields of ds except OSVersion, as the
// Rust populate_with does.
func (r *Result) populateWith(ds Result) {
	if ds.Name != "" {
		r.Name = ds.Name
	}
	if ds.Category != "" {
		r.Category = ds.Category
	}
	if ds.OS != "" {
		r.OS = ds.OS
	}
	if ds.BrowserType != "" {
		r.BrowserType = ds.BrowserType
	}
	if ds.Version != "" {
		r.Version = ds.Version
	}
	if ds.Vendor != "" {
		r.Vendor = ds.Vendor
	}
}

func populate(r *Result, label string) bool {
	ds, ok := dataset[label]
	if ok {
		r.populateWith(ds)
	}
	return ok
}

func capture(re *regexp.Regexp, s string) (string, bool) {
	m := re.FindStringSubmatchIndex(s)
	if m == nil {
		return "", false
	}
	return s[m[2]:m[3]], true
}

func captureOr(re *regexp.Regexp, s, fallback string) string {
	if v, ok := capture(re, s); ok {
		return v
	}
	return fallback
}

func tryCrawler(agent string, r *Result) bool {
	return challengeGoogle(agent, r) || challengeCrawlers(agent, r)
}

func tryOS(agent string, r *Result) bool {
	return challengeWindows(agent, r) ||
		challengeOSX(agent, r) ||
		challengeLinux(agent, r) ||
		challengeSmartphone(agent, r) ||
		challengeMobilephone(agent, r) ||
		challengeAppliance(agent, r) ||
		challengeMiscOS(agent, r)
}

func tryBrowser(agent string, r *Result) bool {
	return challengeMSIE(agent, r) ||
		challengeVersioned(agent, r, rxMSEdge, "Edge") ||
		challengeVersioned(agent, r, rxVivaldi, "Vivaldi") ||
		challengeVersioned(agent, r, rxFirefoxIOS, "Firefox") ||
		challengeYandexBrowser(agent, r) ||
		challengeSamsung(agent, r) ||
		challengeSafariChrome(agent, r) ||
		challengeFirefox(agent, r) ||
		challengeOpera(agent, r) ||
		challengeWebview(agent, r)
}

func tryMobilephone(agent string, r *Result) bool {
	return challengeDocomo(agent, r) ||
		challengeAu(agent, r) ||
		challengeSoftbank(agent, r) ||
		challengeWillcom(agent, r) ||
		challengeMiscMobilephone(agent, r)
}

func tryAppliance(agent string, r *Result) bool {
	return challengePlaystation(agent, r) ||
		challengeNintendo(agent, r) ||
		challengeDigitalTV(agent, r)
}

func tryMisc(agent string, r *Result) bool {
	return challengeDesktopTools(agent, r)
}

func tryRareCases(agent string, r *Result) bool {
	return challengeSmartphonePatterns(agent, r) ||
		challengeSleipnir(agent, r) ||
		challengeHTTPLibrary(agent, r) ||
		challengeMaybeRSSReader(agent, r) ||
		challengeMaybeCrawler(agent, r)
}

func challengeGoogle(agent string, r *Result) bool {
	if !strings.Contains(agent, "Google") {
		return false
	}
	switch {
	case strings.Contains(agent, "compatible; Googlebot"):
		if strings.Contains(agent, "compatible; Googlebot-Mobile") {
			return populate(r, "GoogleBotMobile")
		}
		return populate(r, "GoogleBot")
	case strings.Contains(agent, "compatible; AdsBot-Google-Mobile;"):
		return populate(r, "AdsBotGoogleMobile")
	case strings.HasPrefix(agent, "AdsBot-Google"):
		return populate(r, "AdsBotGoogle")
	case strings.Contains(agent, "Googlebot-Image/"):
		return populate(r, "GoogleBot")
	case strings.Contains(agent, "Mediapartners-Google") &&
		(strings.Contains(agent, "compatible; Mediapartners-Google") || agent == "Mediapartners-Google"):
		return populate(r, "GoogleMediaPartners")
	case strings.Contains(agent, "Feedfetcher-Google;"):
		return populate(r, "GoogleFeedFetcher")
	case strings.Contains(agent, "AppEngine-Google"):
		return populate(r, "GoogleAppEngine")
	case strings.Contains(agent, "Google Web Preview"):
		return populate(r, "GoogleWebPreview")
	}
	return false
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func hasAnyPrefix(s string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func challengeCrawlers(agent string, r *Result) bool {
	if containsAny(agent, "Yahoo", "help.yahoo.co.jp/help/jp/", "listing.yahoo.co.jp/support/faq/") {
		switch {
		case strings.Contains(agent, "compatible; Yahoo! Slurp"):
			return populate(r, "YahooSlurp")
		case containsAny(agent,
			"YahooFeedSeekerJp",
			"YahooFeedSeekerBetaJp",
			"crawler (http://listing.yahoo.co.jp/support/faq/",
			"crawler (http://help.yahoo.co.jp/help/jp/",
			"Y!J-BRZ/YATSHA crawler",
			"Y!J-BRY/YATSH crawler"):
			return populate(r, "YahooJP")
		case strings.Contains(agent, "Yahoo Pipes"):
			return populate(r, "YahooPipes")
		}
	}
	switch {
	case strings.Contains(agent, "msnbot"):
		return populate(r, "msnbot")
	case strings.Contains(agent, "bingbot") && strings.Contains(agent, "compatible; bingbot"):
		return populate(r, "bingbot")
	case strings.Contains(agent, "BingPreview"):
		return populate(r, "BingPreview")
	case strings.Contains(agent, "Baidu") &&
		containsAny(agent, "compatible; Baiduspider", "Baiduspider+", "Baiduspider-image+"):
		return populate(r, "Baiduspider")
	case strings.Contains(agent, "Yeti") &&
		containsAny(agent, "http://help.naver.com/robots", "http://help.naver.com/support/robots.html", "http://naver.me/bot"):
		return populate(r, "Yeti")
	case strings.Contains(agent, "FeedBurner/"):
		return populate(r, "FeedBurner")
	case strings.Contains(agent, "facebookexternalhit"):
		return populate(r, "facebook")
	case strings.Contains(agent, "Twitterbot/"):
		return populate(r, "twitter")
	case strings.Contains(agent, "ichiro") &&
		containsAny(agent, "http://help.goo.ne.jp/door/crawler.html", "compatible; ichiro/mobile goo;"):
		return populate(r, "goo")
	case strings.Contains(agent, "gooblogsearch/"):
		return populate(r, "goo")
	case strings.Contains(agent, "Apple-PubSub"):
		return populate(r, "ApplePubSub")
	case strings.Contains(agent, "(www.radian6.com/crawler)"):
		return populate(r, "radian6")
	case strings.Contains(agent, "Genieo/"):
		return populate(r, "Genieo")
	case strings.Contains(agent, "labs.topsy.com/butterfly/"):
		return populate(r, "topsyButterfly")
	case strings.Contains(agent, "rogerbot/1.0 (http://www.seomoz.org/dp/rogerbot"):
		return populate(r, "rogerbot")
	case strings.Contains(agent, "compatible; AhrefsBot/"):
		return populate(r, "AhrefsBot")
	case containsAny(agent, "livedoor FeedFetcher", "Fastladder FeedFetcher"):
		return populate(r, "livedoorFeedFetcher")
	case containsAny(agent, "Hatena Antenna", "Hatena Pagetitle Agent", "Hatena Diary RSS"):
		return populate(r, "Hatena")
	case containsAny(agent, "mixi-check", "mixi-crawler", "mixi-news-crawler"):
		return populate(r, "mixi")
	case strings.Contains(agent, "Indy Library") && strings.Contains(agent, "compatible; Indy Library"):
		return populate(r, "IndyLibrary")
	case strings.Contains(agent, "trendictionbot"):
		return populate(r, "trendictionbot")
	}
	return false
}

func challengeMSIE(agent string, r *Result) bool {
	if !containsAny(agent, "compatible; MSIE", "Trident/", "IEMobile") {
		return false
	}
	if v, ok := capture(rxMSIE, agent); ok {
		r.Version = v
	} else if rxTrident.MatchString(agent) {
		r.Version = captureOr(rxTridentVersion, agent, valueUnknown)
	} else {
		r.Version = captureOr(rxIEMobile, agent, valueUnknown)
	}
	return populate(r, "MSIE")
}

func challengeVersioned(agent string, r *Result, re *regexp.Regexp, label string) bool {
	v, ok := capture(re, agent)
	if !ok {
		return false
	}
	r.Version = v
	return populate(r, label)
}

func challengeYandexBrowser(agent string, r *Result) bool {
	if !strings.Contains(agent, "YaBrowser/") {
		return false
	}
	return challengeVersioned(agent, r, rxYaBrowserVersion, "YaBrowser")
}

func challengeSafariChrome(agent string, r *Result) bool {
	if strings.Contains(agent, "Chrome") && strings.Contains(agent, "wv") {
		return false
	}
	if !strings.Contains(agent, "Safari/") {
		return false
	}
	if chromeVersion, ok := capture(rxChrome, agent); ok {
		if v, ok := capture(rxOPR, agent); ok {
			if !populate(r, "Opera") {
				return false
			}
			r.Version = v
			return true
		}
		if !populate(r, "Chrome") {
			return false
		}
		r.Version = chromeVersion
		return true
	}
	version := captureOr(rxVersion, agent, valueUnknown)
	if strings.Contains(agent, "GSA") {
		if v, ok := capture(rxGSAVersion, agent); ok {
			r.Version = v
			return populate(r, "GSA")
		}
	}
	if !populate(r, "Safari") {
		return false
	}
	r.Version = version
	return true
}

func challengeFirefox(agent string, r *Result) bool {
	if !strings.Contains(agent, "Firefox/") {
		return false
	}
	version := captureOr(rxFirefox, agent, valueUnknown)
	if !populate(r, "Firefox") {
		return false
	}
	r.Version = version
	return true
}

func challengeOpera(agent string, r *Result) bool {
	if !strings.Contains(agent, "Opera") {
		return false
	}
	version, ok := capture(rxVersion, agent)
	if !ok {
		version = captureOr(rxOperaVersion, agent, valueUnknown)
	}
	if !populate(r, "Opera") {
		return false
	}
	r.Version = version
	return true
}

func challengeWebview(agent string, r *Result) bool {
	version, hasVersion := capture(rxVersion, agent)
	if strings.Contains(agent, "Chrome") && strings.Contains(agent, "wv") {
		if !hasVersion {
			version = valueUnknown
		}
		r.Version = version
		populate(r, "Webview")
		return true
	}
	if !rxWebview.MatchString(agent) || strings.Contains(agent, "Safari/") {
		return false
	}
	if !populate(r, "Webview") {
		return false
	}
	if version != "" {
		r.Version = version
	}
	return true
}

func challengeDocomo(agent string, r *Result) bool {
	if !strings.Contains(agent, "DoCoMo") && !strings.Contains(agent, ";FOMA;") {
		return false
	}
	version, ok := capture(rxDocomoVersion, agent)
	if !ok {
		version = captureOr(rxFomaVersion, agent, valueUnknown)
	}
	if !populate(r, "docomo") {
		return false
	}
	r.Version = version
	return true
}

func challengeAu(agent string, r *Result) bool {
	if !strings.Contains(agent, "KDDI-") {
		return false
	}
	version := captureOr(rxKDDI, agent, valueUnknown)
	if !populate(r, "au") {
		return false
	}
	r.Version = version
	return true
}

func challengeSoftbank(agent string, r *Result) bool {
	if !containsAny(agent, "SoftBank", "Vodafone", "J-PHONE") {
		return false
	}
	version := captureOr(rxSoftbank, agent, valueUnknown)
	if !populate(r, "SoftBank") {
		return false
	}
	r.Version = version
	return true
}

func challengeWillcom(agent string, r *Result) bool {
	if !strings.Contains(agent, "WILLCOM") && !strings.Contains(agent, "DDIPOCKET") {
		return false
	}
	version := captureOr(rxWillcom, agent, valueUnknown)
	if !populate(r, "willcom") {
		return false
	}
	r.Version = version
	return true
}

func challengeMiscMobilephone(agent string, r *Result) bool {
	switch {
	case strings.Contains(agent, "jig browser"):
		if !populate(r, "jig") {
			return false
		}
		if v, ok := capture(rxJig, agent); ok {
			r.Version = v
		}
		return true
	case containsAny(agent, "emobile/", "OpenBrowser", "Browser/Obigo-Browser"):
		return populate(r, "emobile")
	case strings.Contains(agent, "SymbianOS"):
		return populate(r, "SymbianOS")
	case strings.Contains(agent, "Hatena-Mobile-Gateway/"):
		if !populate(r, "MobileTranscoder") {
			return false
		}
		r.Version = "Hatena"
		return true
	case strings.Contains(agent, "livedoor-Mobile-Gateway/"):
		if !populate(r, "MobileTranscoder") {
			return false
		}
		r.Version = "livedoor"
		return true
	}
	return false
}

func challengePlaystation(agent string, r *Result) bool {
	var label string
	var rx *regexp.Regexp
	switch {
	case strings.Contains(agent, "PSP (PlayStation Portable)"):
		label, rx = "PSP", rxPSPOSVersion
	case strings.Contains(agent, "PlayStation Vita"):
		label, rx = "PSVita", rxPSVitaOSVersion
	case strings.Contains(agent, "PLAYSTATION 3 ") || strings.Contains(agent, "PLAYSTATION 3;"):
		label, rx = "PS3", rxPS3OSVersion
	case strings.Contains(agent, "PlayStation 4 "):
		label, rx = "PS4", rxPS4OSVersion
	default:
		return false
	}
	osVersion, _ := capture(rx, agent)
	if !populate(r, label) {
		return false
	}
	if osVersion != "" {
		r.OSVersion = osVersion
	}
	return true
}

func challengeNintendo(agent string, r *Result) bool {
	switch {
	case strings.Contains(agent, "Nintendo 3DS;"):
		return populate(r, "Nintendo3DS")
	case strings.Contains(agent, "Nintendo DSi;"):
		return populate(r, "NintendoDSi")
	case strings.Contains(agent, "Nintendo Wii;"):
		return populate(r, "NintendoWii")
	case strings.Contains(agent, "(Nintendo WiiU)"):
		return populate(r, "NintendoWiiU")
	}
	return false
}

func challengeDigitalTV(agent string, r *Result) bool {
	return strings.Contains(agent, "InettvBrowser/") && populate(r, "DigitalTV")
}

var windowsLabels = map[string]string{
	"NT 10.0": "Win10",
	"NT 6.3":  "Win8.1",
	"NT 6.2":  "Win8",
	"NT 6.1":  "Win7",
	"NT 6.0":  "WinVista",
	"NT 5.1":  "WinXP",
	"NT 5.0":  "Win2000",
	"NT 4.0":  "WinNT4",
	"98":      "Win98",
	"95":      "Win95",
	"CE":      "WinCE",
}

// setOS copies the dataset entry's Name into OS, as the Rust OS challenges do.
func setOS(r *Result, label string) bool {
	ds, ok := dataset[label]
	if !ok {
		return false
	}
	r.Category = ds.Category
	r.OS = ds.Name
	return true
}

// setOSFromOS copies the dataset entry's OS field into OS.
func setOSFromOS(r *Result, label string) bool {
	ds, ok := dataset[label]
	if !ok {
		return false
	}
	r.Category = ds.Category
	r.OS = ds.OS
	return true
}

func challengeWindows(agent string, r *Result) bool {
	if !strings.Contains(agent, "Windows") {
		return false
	}
	if strings.Contains(agent, "Xbox") {
		if strings.Contains(agent, "Xbox; Xbox One)") {
			return populate(r, "XboxOne")
		}
		return populate(r, "Xbox360")
	}
	version, ok := capture(rxWindowsVersion, agent)
	if !ok {
		return setOS(r, "Win")
	}
	label, ok := windowsLabels[version]
	if !ok {
		v, ok := capture(rxWinPhone, version)
		if !ok {
			return false
		}
		label, version = "WinPhone", v
	}
	if !setOS(r, label) {
		return false
	}
	if version != "" {
		r.OSVersion = version
	}
	return true
}

func challengeOSX(agent string, r *Result) bool {
	if !strings.Contains(agent, "Mac OS X") {
		return false
	}
	label := "OSX"
	var version string
	if strings.Contains(agent, "like Mac OS X") {
		switch {
		case strings.Contains(agent, "iPhone;"):
			label = "iPhone"
		case strings.Contains(agent, "iPad;"):
			label = "iPad"
		case strings.Contains(agent, "iPod"):
			label = "iPod"
		}
		version, _ = capture(rxIPhoneOSVersion, agent)
	} else {
		version, _ = capture(rxOSXOSVersion, agent)
	}
	if !setOS(r, label) {
		return false
	}
	if version != "" {
		r.OSVersion = strings.ReplaceAll(version, "_", ".")
	}
	return true
}

func challengeLinux(agent string, r *Result) bool {
	if !strings.Contains(agent, "Linux") {
		return false
	}
	label := "Linux"
	var osVersion string
	if strings.Contains(agent, "Android") {
		label = "Android"
		osVersion, _ = capture(rxAndroidOSVersion, agent)
	}
	if !setOS(r, label) {
		return false
	}
	if osVersion != "" {
		r.OSVersion = osVersion
	}
	return true
}

func challengeSmartphone(agent string, r *Result) bool {
	var label, osVersion string
	switch {
	case strings.Contains(agent, "iPhone"):
		label = "iPhone"
	case strings.Contains(agent, "iPad"):
		label = "iPad"
	case strings.Contains(agent, "iPod"):
		label = "iPod"
	case strings.Contains(agent, "Android"):
		label = "Android"
		osVersion, _ = capture(rxAndroidOSVersion, agent)
	case strings.Contains(agent, "CFNetwork"):
		label = "iOS"
	case strings.Contains(agent, "BB10"):
		label = "BlackBerry10"
		osVersion, _ = capture(rxBlackBerry10OSVer, agent)
		r.Version = valueUnknown
	case strings.Contains(agent, "BlackBerry"):
		label = "BlackBerry"
		osVersion, _ = capture(rxBlackBerryOSVer, agent)
	}
	if r.Name == dataset["Firefox"].Name {
		if v, ok := capture(rxFirefoxOS, agent); ok {
			label, osVersion = "FirefoxOS", v
		}
	}
	if label == "" || !setOS(r, label) {
		return false
	}
	if osVersion != "" {
		r.OSVersion = osVersion
	}
	return true
}

func challengeMobilephone(agent string, r *Result) bool {
	if strings.Contains(agent, "KDDI-") {
		if term, ok := capture(rxKDDI, agent); ok {
			if !setOSFromOS(r, "au") {
				return false
			}
			r.Version = term
			return true
		}
	}
	if strings.Contains(agent, "WILLCOM") || strings.Contains(agent, "DDIPOCKET") {
		if term, ok := capture(rxWillcom, agent); ok {
			if !setOSFromOS(r, "willcom") {
				return false
			}
			r.Version = term
			return true
		}
	}
	if strings.Contains(agent, "SymbianOS") {
		return setOSFromOS(r, "SymbianOS")
	}
	// The transcoder branches below populate the result yet report false,
	// exactly as the Rust crate does.
	if strings.Contains(agent, "Google Wireless Transcoder") {
		if !populate(r, "MobileTranscoder") {
			return false
		}
		r.Version = "Google"
	}
	if strings.Contains(agent, "Naver Transcoder") {
		if !populate(r, "MobileTranscoder") {
			return false
		}
		r.Version = "Naver"
	}
	return false
}

func challengeDesktopTools(agent string, r *Result) bool {
	switch {
	case strings.Contains(agent, "AppleSyndication/"):
		return populate(r, "SafariRSSReader")
	case strings.Contains(agent, "compatible; Google Desktop/"):
		return populate(r, "GoogleDesktop")
	case strings.Contains(agent, "Windows-RSS-Platform"):
		return populate(r, "WindowsRSSReader")
	}
	return false
}

func challengeSmartphonePatterns(agent string, r *Result) bool {
	return strings.Contains(agent, "CFNetwork/") && setOS(r, "iOS")
}

func challengeSamsung(agent string, r *Result) bool {
	if !strings.Contains(agent, "SamsungBrowser/") {
		return false
	}
	version := captureOr(rxSamsungBrowser, agent, valueUnknown)
	populate(r, "SamsungBrowser")
	r.Version = version
	return true
}

func challengeSleipnir(agent string, r *Result) bool {
	if !strings.Contains(agent, "Sleipnir/") {
		return false
	}
	version := captureOr(rxSleipnirVersion, agent, valueUnknown)
	populate(r, "Sleipnir")
	if !setOS(r, "Win") {
		return false
	}
	r.Version = version
	return true
}

func challengeHTTPLibrary(agent string, r *Result) bool {
	var version string
	switch {
	case rxHTTPClient.MatchString(agent) || rxHTTPClientOther.MatchString(agent) ||
		strings.Contains(agent, "Java(TM) 2 Runtime Environment,"):
		version = "Java"
	case strings.HasPrefix(agent, "Wget/"):
		version = "wget"
	case hasAnyPrefix(agent, "libwww-perl", "WWW-Mechanize", "LWP::Simple", "LWP ", "lwp-trivial"):
		version = "perl"
	case hasAnyPrefix(agent, "Ruby", "feedzirra", "Typhoeus"):
		version = "ruby"
	case hasAnyPrefix(agent, "Python-urllib/", "Twisted "):
		version = "python"
	case rxPHP.MatchString(agent) || rxPEAR.MatchString(agent):
		version = "php"
	case strings.HasPrefix(agent, "curl/"):
		version = "curl"
	default:
		return false
	}
	if !populate(r, "HTTPLibrary") {
		return false
	}
	r.Version = version
	return true
}

// challengeMaybeRSSReader matches Rust's agent.to_lowercase().contains(...)
// with a case-insensitive regexp: among the letters of "headline-reader", only
// ASCII uppercase lowercases to them in Rust (U+0130 yields "i" plus U+0307), and
// Go's simple case folding has the same orbits for those letters.
func challengeMaybeRSSReader(agent string, r *Result) bool {
	if rxMaybeRSS.MatchString(agent) || rxHeadlineReader.MatchString(agent) || strings.Contains(agent, "cococ/") {
		return populate(r, "VariousRSSReader")
	}
	return false
}

func challengeMaybeCrawler(agent string, r *Result) bool {
	if rxMaybeCrawler.MatchString(agent) ||
		rxMaybeCrawlerOther.MatchString(agent) ||
		strings.Contains(agent, "ASP-Ranker Feed Crawler") ||
		rxMaybeFeedParser.MatchString(agent) ||
		rxMaybeWatchdog.MatchString(agent) {
		return populate(r, "VariousCrawler")
	}
	return false
}

func challengeAppliance(agent string, r *Result) bool {
	switch {
	case strings.Contains(agent, "Nintendo DSi;"):
		return setOSFromOS(r, "NintendoDSi")
	case strings.Contains(agent, "Nintendo Wii;"):
		return setOSFromOS(r, "NintendoWii")
	}
	return false
}

func challengeMiscOS(agent string, r *Result) bool {
	var label string
	switch {
	case strings.Contains(agent, "(Win98;"):
		r.OSVersion = "98"
		label = "Win98"
	case strings.Contains(agent, "Macintosh; U; PPC;") || strings.Contains(agent, "Mac_PowerPC"):
		if v, ok := capture(rxPPCOSVersion, agent); ok {
			r.OSVersion = v
		}
		label = "MacOS"
	case strings.Contains(agent, "X11; FreeBSD "):
		if v, ok := capture(rxFreeBSDOSVersion, agent); ok {
			r.OSVersion = v
		}
		label = "BSD"
	case strings.Contains(agent, "X11; CrOS "):
		if v, ok := capture(rxChromeOSVersion, agent); ok {
			r.OSVersion = v
		}
		label = "ChromeOS"
	default:
		return false
	}
	return setOS(r, label)
}
