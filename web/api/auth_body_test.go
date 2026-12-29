package api

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// countingBodyReader records how many bytes a component consumed from a body.
type countingBodyReader struct {
	reader io.Reader
	read   int
}

func (c *countingBodyReader) Read(p []byte) (int, error) {
	n, err := c.reader.Read(p)
	c.read += n
	return n, err
}

func (c *countingBodyReader) Close() error { return nil }

// TestExtractClientTokenProbesBodyWithinBound guards the identity stage: a
// 16 MiB anonymous POST used to be fully buffered before any handler or size
// limit applied. The body fallback is kept for old agents, but only a bounded
// prefix may be inspected and the remainder has to stay readable.
func TestExtractClientTokenProbesBodyWithinBound(t *testing.T) {
	gin.SetMode(gin.TestMode)

	const size = 16 << 20
	payload := bytes.Repeat([]byte("a"), size)
	body := &countingBodyReader{reader: bytes.NewReader(payload)}
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/api/clients/v2/rpc", nil)
	c.Request.Body = body

	if token := extractClientToken(c); token != "" {
		t.Fatalf("expected no token from body, got %q", token)
	}
	// peekJSONObjectBody 为了识别超限会多读 1 字节（maxBytes+1）。
	limit := maxClientTokenBodyBytes + 1
	if int64(body.read) > limit {
		t.Fatalf("identity stage read %d body bytes, want at most %d", body.read, limit)
	}

	rest, err := io.ReadAll(c.Request.Body)
	if err != nil {
		t.Fatalf("read restored body: %v", err)
	}
	if len(rest) != size {
		t.Fatalf("restored body is %d bytes, want %d", len(rest), size)
	}
}

// TestExtractClientTokenQueryCompatibility keeps the agent protocol working:
// the client token is carried in the query string.
func TestExtractClientTokenQueryCompatibility(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cases := []struct {
		name  string
		query string
		want  string
	}{
		{name: "token", query: "?token=agent-token", want: "agent-token"},
		{name: "authorization query", query: "?Authorization=agent-token-2", want: "agent-token-2"},
		{name: "token wins over authorization", query: "?token=first&Authorization=second", want: "first"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := gin.CreateTestContext(httptest.NewRecorder())
			c.Request = httptest.NewRequest(http.MethodPost, "/api/clients/v2/rpc"+tc.query, nil)
			if got := extractClientToken(c); got != tc.want {
				t.Fatalf("extractClientToken() = %q, want %q", got, tc.want)
			}
		})
	}
}
