package server

import (
	"net/http"
	"testing"
)

// TestErrorCodeForStatuses 验证状态码与稳定错误码的映射，422 不得回落为内部错误。
func TestErrorCodeForStatuses(t *testing.T) {
	cases := map[int]string{
		http.StatusBadRequest:          errCodeInvalidRequest,
		http.StatusUnauthorized:        errCodeUnauthorized,
		http.StatusForbidden:           errCodeForbidden,
		http.StatusNotFound:            errCodeNotFound,
		http.StatusConflict:            errCodeConflict,
		http.StatusTooManyRequests:     errCodeRateLimited,
		http.StatusNotImplemented:      errCodeNotImplemented,
		http.StatusBadGateway:          errCodeBadGateway,
		http.StatusServiceUnavailable:  errCodeUnavailable,
		http.StatusUnprocessableEntity: errCodeUnprocessable,
		http.StatusInternalServerError: errCodeInternal,
	}
	for status, want := range cases {
		if got := errorCodeFor(status); got != want {
			t.Fatalf("status %d: code = %q, want %q", status, got, want)
		}
	}
}
