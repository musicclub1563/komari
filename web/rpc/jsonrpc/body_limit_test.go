package jsonrpc

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/rpc"
)

// TestParseRequestsBatchLimit bounds fan-out independently of the body size.
func TestParseRequestsBatchLimit(t *testing.T) {
	requests := make([]map[string]any, 0, rpc.MaxBatchRequests+1)
	for i := 0; i <= rpc.MaxBatchRequests; i++ {
		requests = append(requests, map[string]any{
			"jsonrpc": "2.0",
			"method":  "rpc.help",
			"id":      i,
		})
	}
	payload, err := json.Marshal(requests)
	if err != nil {
		t.Fatal(err)
	}

	if _, jerr := rpc.ParseRequests(payload); jerr == nil {
		t.Fatal("expected batch-too-large error")
	} else if jerr.Code != rpc.InvalidRequest {
		t.Fatalf("error code = %d, want %d", jerr.Code, rpc.InvalidRequest)
	}

	// A batch at the limit still parses.
	withinLimit, err := json.Marshal(requests[:rpc.MaxBatchRequests])
	if err != nil {
		t.Fatal(err)
	}
	if _, jerr := rpc.ParseRequests(withinLimit); jerr != nil {
		t.Fatalf("batch at the limit was rejected: %v", jerr)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (errReader) Close() error             { return nil }

// TestServePostPropagatesReadError keeps a real read failure a 400 parse error
// instead of being reported as a size limit.
func TestServePostPropagatesReadError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/api/rpc2", servePost)

	req := httptest.NewRequest(http.MethodPost, "/api/rpc2", nil)
	req.Body = errReader{}
	req.ContentLength = -1
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusBadRequest)
	}
}

// TestServePostAcceptsNormalRequest keeps normal JSON-RPC bodies readable.
func TestServePostAcceptsNormalRequest(t *testing.T) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/api/rpc2", servePost)

	body := []byte(`{"jsonrpc":"2.0","method":"rpc.help","id":1}`)
	req := httptest.NewRequest(http.MethodPost, "/api/rpc2", bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("normal request hit the body limit (status=%d body=%s)", w.Code, w.Body.String())
	}
}
