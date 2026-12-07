package traffic

import (
	"log/slog"
	"maps"
	"math"
	"slices"

	"github.com/coollabsio/sentinel/internal/store"
	"github.com/coollabsio/sentinel/internal/traffic/sketches"
)

// Tier compaction rolls 1m rows into 1h and 1h into 1d. Only closed buckets
// are processed, one bucket per transaction, and each destination is
// recomputed from the finer rows plus its existing contents, so late
// arrivals cannot clobber sketches.

const (
	hourMS = 3_600_000
	dayMS  = 86_400_000
	// compactionTopN is the minimum top-N after compaction: a coarse bucket
	// unions many finer buckets.
	compactionTopN = 200
)

// EffectiveTopN is the compaction cap, widened by a larger configured top-N.
func EffectiveTopN(configured int) int {
	return max(configured, compactionTopN)
}

// Compact1mTo1h rolls every closed hour of 1m rows into the 1h tier and
// returns the number of rows written. No consumer reads finer than 1h, so
// nothing is held back.
func Compact1mTo1h(s *store.AnalyticsStore, now int64, topn int) (int, error) {
	return compactTier(s, store.TierM1, store.TierH1, hourMS, now, EffectiveTopN(topn), 0)
}

// Compact1hTo1d rolls every closed day of 1h rows into the 1d tier. The
// range=24h series reads only the 1m and 1h tiers, so a 1h row is held a
// full day past its day boundary.
func Compact1hTo1d(s *store.AnalyticsStore, now int64, topn int) (int, error) {
	return compactTier(s, store.TierH1, store.TierD1, dayMS, now, EffectiveTopN(topn), dayMS)
}

// floorTo floors towards negative infinity, so a pre-epoch timestamp lands
// in its own bucket, not the following one.
func floorTo(bucket, width int64) int64 {
	q := bucket / width
	if bucket%width < 0 {
		q--
	}
	return q * width
}

func satSub(a, b int64) int64 {
	if b > 0 && a < math.MinInt64+b {
		return math.MinInt64
	}
	if b < 0 && a > math.MaxInt64+b {
		return math.MaxInt64
	}
	return a - b
}

func satAdd(a, b int64) int64 { return satSub(a, -b) }

// compactTier rolls every closed width-wide bucket of from up into to. The
// upper bound floor(now-hold) excludes the bucket now falls in; cap is the
// effective top-N, applied as given so tests can evict at small values.
func compactTier(s *store.AnalyticsStore, from, to store.Tier, width, now int64, cap int, hold int64) (int, error) {
	cutoff := floorTo(satSub(now, hold), width)
	buckets, err := s.DistinctBucketsBefore(from, cutoff)
	if err != nil {
		return 0, err
	}
	coarse := make([]int64, len(buckets))
	for i, b := range buckets {
		coarse[i] = floorTo(b, width)
	}
	coarse = slices.Compact(coarse)

	written := 0
	for _, start := range coarse {
		n, err := s.CompactWindow(from, to, start, satAdd(start, width), func(src, dst store.TierRows) store.TierRows {
			return store.TierRows{
				Stats:     mergeStats(slices.Concat(src.Stats, dst.Stats), start),
				Paths:     mergePaths(slices.Concat(src.Paths, dst.Paths), start, cap),
				Breakdown: mergeBreakdown(slices.Concat(src.Breakdown, dst.Breakdown), start, cap),
			}
		})
		if err != nil {
			return written, err
		}
		written += n
	}
	return written, nil
}

type compactStatsAcc struct {
	requests, bytesIn, bytesOut int64
	s2xx, s3xx, s4xx, s5xx      int64
	digests                     []*sketches.LatencyDigest
	uniques                     *sketches.Uniques
}

// mergeStats sums counters and merges sketches per (app, host). Groups keep
// first-seen order, and digests merge in row order, as in Rust.
func mergeStats(rows []store.StatsRow, bucket int64) []store.StatsRow {
	groups := map[appHost]*compactStatsAcc{}
	var order []appHost
	for _, row := range rows {
		k := appHost{row.App, row.Host}
		acc := groups[k]
		if acc == nil {
			acc = &compactStatsAcc{uniques: sketches.NewUniques()}
			groups[k] = acc
			order = append(order, k)
		}
		acc.requests += row.Requests
		acc.bytesIn += row.BytesIn
		acc.bytesOut += row.BytesOut
		acc.s2xx += row.S2xx
		acc.s3xx += row.S3xx
		acc.s4xx += row.S4xx
		acc.s5xx += row.S5xx
		if d, ok := decodeDigest(row.LatencyTDigest); ok {
			acc.digests = append(acc.digests, d)
		}
		if err := acc.uniques.MergeBytes(row.UniquesHLL); err != nil {
			slog.Warn("compaction: skipping undecodable uniques sketch", "error", err)
		}
	}

	out := make([]store.StatsRow, 0, len(order))
	for _, k := range order {
		acc := groups[k]
		out = append(out, store.StatsRow{
			Bucket: bucket, App: k.app, Host: k.host,
			Requests: acc.requests, BytesIn: acc.bytesIn, BytesOut: acc.bytesOut,
			S2xx: acc.s2xx, S3xx: acc.s3xx, S4xx: acc.s4xx, S5xx: acc.s5xx,
			LatencyTDigest: sketches.MergeLatency(acc.digests).ToBytes(),
			// NOT NULL: an empty-but-valid sketch even if none decoded, so
			// the next tier up can still decode it.
			UniquesHLL: acc.uniques.ToBytes(),
		})
	}
	return out
}

type compactPathAcc struct {
	requests, bytesOut, s4xx, s5xx int64
	digests                        []*sketches.LatencyDigest
}

// mergePaths merges by (app, path) and re-caps each app's set. Incoming
// __other__ rows go straight to TopN.Other so they never compete with real
// paths.
func mergePaths(rows []store.PathRow, bucket int64, topn int) []store.PathRow {
	groups := map[appPath]*compactPathAcc{}
	var order []appPath
	tops := map[string]*sketches.TopN{}
	var apps []string
	otherErrors := map[string]*errorCounts{}
	otherFor := func(app string) *errorCounts {
		e := otherErrors[app]
		if e == nil {
			e = &errorCounts{}
			otherErrors[app] = e
		}
		return e
	}

	for _, row := range rows {
		top := tops[row.App]
		if top == nil {
			top = &sketches.TopN{}
			tops[row.App] = top
			apps = append(apps, row.App)
		}
		reqs, bytes := uint64(max(row.Requests, 0)), uint64(max(row.BytesOut, 0))
		if row.Path == other {
			top.Other.Requests += reqs
			top.Other.Bytes += bytes
			e := otherFor(row.App)
			e.s4xx += row.S4xx
			e.s5xx += row.S5xx
			continue
		}
		top.Add(row.Path, reqs, bytes)

		k := appPath{row.App, row.Path}
		acc := groups[k]
		if acc == nil {
			acc = &compactPathAcc{}
			groups[k] = acc
			order = append(order, k)
		}
		acc.requests += row.Requests
		acc.bytesOut += row.BytesOut
		acc.s4xx += row.S4xx
		acc.s5xx += row.S5xx
		if d, ok := decodeDigest(row.LatencyTDigest); ok {
			acc.digests = append(acc.digests, d)
		}
	}

	for _, top := range tops {
		top.Cap(topn)
	}

	var out []store.PathRow
	for _, k := range order {
		acc := groups[k]
		if _, kept := tops[k.app].Counts[k.path]; !kept {
			// Evicted by the cap: its counters already live in top.Other.
			e := otherFor(k.app)
			e.s4xx += acc.s4xx
			e.s5xx += acc.s5xx
			continue
		}
		out = append(out, store.PathRow{
			Bucket: bucket, App: k.app, Path: k.path,
			Requests: acc.requests, BytesOut: acc.bytesOut,
			S4xx: acc.s4xx, S5xx: acc.s5xx,
			LatencyTDigest: sketches.MergeLatency(acc.digests).ToBytes(),
		})
	}
	for _, app := range apps {
		top := tops[app]
		if top.Other.Requests == 0 {
			continue
		}
		var errs errorCounts
		if e := otherErrors[app]; e != nil {
			errs = *e
		}
		out = append(out, store.PathRow{
			Bucket: bucket, App: app, Path: other,
			Requests: int64(top.Other.Requests), BytesOut: int64(top.Other.Bytes),
			S4xx: errs.s4xx, S5xx: errs.s5xx,
			LatencyTDigest: (&sketches.LatencyDigest{}).ToBytes(),
		})
	}
	return out
}

type appDim struct{ app, dimension string }

// mergeBreakdown merges by (app, dimension) and re-ranks each whole group.
// Incoming __other__ rows go straight to the overflow counter.
func mergeBreakdown(rows []store.BreakdownRow, bucket int64, topn int) []store.BreakdownRow {
	groups := map[appDim]*sketches.TopN{}
	var order []appDim
	for _, row := range rows {
		k := appDim{row.App, row.Dimension}
		top := groups[k]
		if top == nil {
			top = &sketches.TopN{}
			groups[k] = top
			order = append(order, k)
		}
		reqs, bytes := uint64(max(row.Requests, 0)), uint64(max(row.BytesOut, 0))
		if row.Value == other {
			top.Other.Requests += reqs
			top.Other.Bytes += bytes
		} else {
			top.Add(row.Value, reqs, bytes)
		}
	}

	var out []store.BreakdownRow
	for _, k := range order {
		top := groups[k]
		top.Cap(topn)
		for _, value := range slices.Sorted(maps.Keys(top.Counts)) {
			c := top.Counts[value]
			out = append(out, store.BreakdownRow{
				Bucket: bucket, App: k.app, Dimension: k.dimension, Value: value,
				Requests: int64(c.Requests), BytesOut: int64(c.Bytes),
			})
		}
		if top.Other.Requests > 0 {
			out = append(out, store.BreakdownRow{
				Bucket: bucket, App: k.app, Dimension: k.dimension, Value: other,
				Requests: int64(top.Other.Requests), BytesOut: int64(top.Other.Bytes),
			})
		}
	}
	return out
}

// decodeDigest degrades a corrupt blob to "no contribution": compaction
// deletes what it consumes, so failing would wedge every later sweep.
func decodeDigest(b []byte) (*sketches.LatencyDigest, bool) {
	d, err := sketches.DecodeLatency(b)
	if err != nil {
		slog.Warn("compaction: skipping undecodable latency digest", "error", err)
		return nil, false
	}
	return d, true
}
