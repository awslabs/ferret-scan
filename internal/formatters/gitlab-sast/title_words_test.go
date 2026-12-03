package gitlabsast

import (
	"math/rand"
	"strings"
	"testing"
)

// TestTitleWordsMatchesStringsTitle pins titleWords to the deprecated strings.Title it replaced,
// so the gitlab-sast names of sub-types without a registry entry stay byte-identical.
func TestTitleWordsMatchesStringsTitle(t *testing.T) {
	for in, want := range map[string]string{
		"visa":                "Visa",
		"credit card":         "Credit Card",
		"social media handle": "Social Media Handle",
		"x-ray 2nd pass":      "X-Ray 2nd Pass",
		"état é\u00a0ünï":     "État É\u00a0Ünï",
		"":                    "",
		"a_b c":               "A_b C",
		"ǆ ǆa":                "ǅ ǅa",
	} {
		if got := titleWords(in); got != want {
			t.Errorf("titleWords(%q) = %q, want %q", in, got, want)
		}
	}
	alphabet := []rune("abz09 _-.'é\u00a0ǆ日\u200b\t")
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 20000; i++ {
		r := make([]rune, rng.Intn(12))
		for j := range r {
			r[j] = alphabet[rng.Intn(len(alphabet))]
		}
		in := string(r)
		//lint:ignore SA1019 the deprecated function is the reference this test compares against
		if got, want := titleWords(in), strings.Title(in); got != want {
			t.Fatalf("titleWords(%q) = %q, strings.Title = %q", in, got, want)
		}
	}
}
