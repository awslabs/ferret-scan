// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package socialmedia

import (
	"sort"
	"strings"
)

// startsWithURLScheme reports whether a match begins with "http://" or "https://", in any case. A link
// begins there whatever letter stands before it ("\thttps://..." in a source string, "xhttps://..."), so
// the check for a match that starts inside a longer host name does not apply to it.
func startsWithURLScheme(match string) bool {
	return len(match) > 7 && (strings.EqualFold(match[:7], "http://") || len(match) > 8 && strings.EqualFold(match[:8], "https://"))
}

// dropContainedMatches keeps one finding per value (#1227): a match whose span lies inside another
// match of the same platform on the same line is not kept on its own. A profile URL written with its
// protocol is matched by the pattern with the protocol and again by the pattern without it, which is
// the shorter span inside the longer one; the longer one stays. Of two matches with the same span the
// one found by the pattern listed first stays. A span that only overlaps another one stays, and so does
// a span inside a match of another platform.
//
// The matches are read in order of start (the longest first), with the furthest end seen so far for each
// platform, so the cost is that of the sort and not quadratic in the matches on a line. The order of
// the slice it returns is that of the slice it was given.
func dropContainedMatches[T any](found []T, key func(T) (platform string, start, end, patternIndex int)) []T {
	if len(found) < 2 {
		return found
	}
	order := make([]int, len(found))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		pa, sa, ea, ia := key(found[order[a]])
		pb, sb, eb, ib := key(found[order[b]])
		if pa != pb {
			return pa < pb
		}
		if sa != sb {
			return sa < sb
		}
		if ea != eb {
			return ea > eb
		}
		return ia < ib
	})
	drop := make([]bool, len(found))
	dropped := 0
	var curPlatform string
	furthest := -1
	for n, i := range order {
		platform, _, end, _ := key(found[i])
		if n == 0 || platform != curPlatform {
			curPlatform, furthest = platform, -1
		}
		if end <= furthest {
			drop[i] = true
			dropped++
			continue
		}
		furthest = end
	}
	if dropped == 0 {
		return found
	}
	kept := make([]T, 0, len(found)-dropped)
	for i, m := range found {
		if !drop[i] {
			kept = append(kept, m)
		}
	}
	return kept
}
