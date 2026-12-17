package server

import (
	"net/http"

	"github.com/go-chi/chi/v5/middleware"
)

// 错误码是面向前端与自动化脚本的稳定契约，文案可以调整，错误码不得随文案变化。
const (
	errCodeInvalidRequest = "invalid_request"
	errCodeUnauthorized   = "unauthorized"
	errCodeForbidden      = "forbidden"
	errCodeNotFound       = "not_found"
	errCodeConflict       = "conflict"
	errCodeRateLimited    = "rate_limited"
	errCodeNotImplemented = "not_implemented"
	errCodeBadGateway     = "bad_gateway"
	errCodeUnavailable    = "unavailable"
	errCodeUnprocessable  = "unprocessable_entity"
	errCodeInternal       = "internal_error"

	// 业务分支错误码：客户端需要据此区分处置方式，而非仅展示文案。
	errCodeTargetNotAuthorized = "target_not_authorized"
	errCodeKillSwitch          = "kill_switch_enabled"
	errCodeQueueFull           = "queue_full"
)

// errorBody 是统一错误信封的错误体，request_id 与访问日志、审计日志共用同一标识。
type errorBody struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	RequestID string `json:"request_id"`
}

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

// writeError 按状态码映射默认错误码后输出统一错误信封。
func writeError(w http.ResponseWriter, r *http.Request, status int, message string) {
	writeErrorCode(w, r, status, errorCodeFor(status), message)
}

// writeErrorCode 输出显式错误码，用于客户端必须区分业务分支的场景。
func writeErrorCode(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	writeJSON(w, status, errorEnvelope{Error: errorBody{
		Code:      code,
		Message:   message,
		RequestID: middleware.GetReqID(r.Context()),
	}})
}

// errorCodeFor 保证任何状态码都有确定错误码，避免客户端读到空值。
func errorCodeFor(status int) string {
	switch status {
	case http.StatusBadRequest:
		return errCodeInvalidRequest
	case http.StatusUnauthorized:
		return errCodeUnauthorized
	case http.StatusForbidden:
		return errCodeForbidden
	case http.StatusNotFound:
		return errCodeNotFound
	case http.StatusConflict:
		return errCodeConflict
	case http.StatusTooManyRequests:
		return errCodeRateLimited
	case http.StatusNotImplemented:
		return errCodeNotImplemented
	case http.StatusBadGateway:
		return errCodeBadGateway
	case http.StatusServiceUnavailable:
		return errCodeUnavailable
	case http.StatusUnprocessableEntity:
		return errCodeUnprocessable
	default:
		return errCodeInternal
	}
}
