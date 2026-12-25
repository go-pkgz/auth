package provider

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAudienceFromRequest(t *testing.T) {
	tbl := []struct{ name, query, want string }{
		{"site", "site=s1", "s1"},
		{"aud", "aud=a1", "a1"},
		{"site is read first", "site=s1&aud=a1", "s1"},
		{"empty site", "site=&aud=a1", "a1"},
		{"neither", "from=http://example.com", ""},
	}
	for _, tt := range tbl {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, audienceFromRequest(httptest.NewRequest(http.MethodGet, "/login?"+tt.query, http.NoBody)))
		})
	}
}
