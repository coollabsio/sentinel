package sketches

import (
	"math"
	"slices"
)

// A port of the tdigests 1.0.1 crate, limited to what LatencyDigest uses.
// Products that Rust adds to another term are wrapped in float64() so Go
// cannot fuse them into an FMA, which would change the rounding.

type centroid struct {
	mean, weight float64
}

func (c *centroid) add(o centroid) {
	if c.weight != 0 {
		total := c.weight + o.weight
		c.mean += o.weight * (o.mean - c.mean) / total
		c.weight = total
	} else {
		*c = o
	}
}

// fromCentroids is TDigest::from_centroids: drop non-positive weights and NaN
// means, then stable-sort by mean. Empty input yields nil, where Rust panics.
func fromCentroids(cs []centroid) []centroid {
	cs = slices.DeleteFunc(cs, func(c centroid) bool {
		return !(c.weight > 0) || math.IsNaN(c.mean)
	})
	if len(cs) == 0 {
		return nil
	}
	slices.SortStableFunc(cs, func(a, b centroid) int {
		switch {
		case a.mean < b.mean:
			return -1
		case a.mean > b.mean:
			return 1
		}
		return 0
	})
	return cs
}

func totalWeight(cs []centroid) float64 {
	var sum float64
	for _, c := range cs {
		sum += c.weight
	}
	return sum
}

func kToQ(k float64) float64 {
	if k >= 0.5 {
		base := 1 - k
		return 1 - float64(2*base*base)
	}
	return 2 * k * k
}

// compress is TDigest::compress.
func compress(cs []centroid, maxCentroids int) []centroid {
	maxCentroids = max(maxCentroids, 3)
	if len(cs) <= maxCentroids {
		return cs
	}

	var lo, hi centroid
	if cs[0].weight <= 1 {
		lo = cs[0]
		cs = cs[1:]
	} else {
		cs[0].weight--
		lo = centroid{cs[0].mean, 1}
	}
	if last := len(cs) - 1; cs[last].weight <= 1 {
		hi = cs[last]
		cs = cs[:last]
	} else {
		cs[last].weight--
		hi = centroid{cs[last].mean, 1}
	}

	merged := make([]centroid, 0, maxCentroids)
	merged = append(merged, lo)

	inner := maxCentroids - 2
	total := totalWeight(cs)
	kLimit := 1
	qLimit := kToQ(float64(kLimit) / float64(inner))
	current := cs[0]
	soFar := current.weight

	for _, c := range cs[1:] {
		proposed := soFar + c.weight
		if q := proposed / total; q <= qLimit || kLimit == inner {
			current.add(c)
		} else {
			merged = append(merged, current)
			current = c
			kLimit++
			qLimit = kToQ(float64(kLimit) / float64(inner))
		}
		soFar = proposed
	}
	return append(merged, current, hi)
}

// estimateQuantile is TDigest::estimate_quantile over a non-empty digest.
func estimateQuantile(cs []centroid, q float64) float64 {
	if q < 0 {
		q = 0
	}
	if q > 1 {
		q = 1
	}
	if len(cs) == 1 {
		return cs[0].mean
	}

	total := totalWeight(cs)
	var cumulative, cumLeft, cumRight float64
	position := 0
	for k, c := range cs {
		cumLeft = cumRight
		cumRight = (float64(2*cumulative) + c.weight - 1) / 2 / (total - 1)
		cumulative += c.weight
		if cumRight >= q {
			break
		}
		position = k + 1
	}

	if position == 0 {
		return cs[0].mean
	}
	if position >= len(cs) {
		return cs[len(cs)-1].mean
	}
	left, right := cs[position-1], cs[position]
	fraction := (q - cumLeft) / (cumRight - cumLeft)
	return float64(left.mean*(1-fraction)) + float64(right.mean*fraction)
}
