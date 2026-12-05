package httpmw

import (
	"bytes"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// bufferedWriter captures the response so we can transform (encrypt) it
// before flushing back to the client.
type bufferedWriter struct {
	gin.ResponseWriter
	body   *bytes.Buffer
	status int
}

func (w *bufferedWriter) Write(b []byte) (int, error) {
	return w.body.Write(b)
}

func (w *bufferedWriter) WriteString(s string) (int, error) {
	return w.body.WriteString(s)
}

func (w *bufferedWriter) WriteHeader(code int) {
	w.status = code
}

// BufferAndMaybeEncrypt buffers the response body and, if the request
// negotiated encrypted responses, encrypts it before flushing.
//
// Place this AFTER Encrypt() and AFTER InjectCipher() in the chain.
func BufferAndMaybeEncrypt() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		original := ctx.Writer
		buf := &bufferedWriter{
			ResponseWriter: original,
			body:           &bytes.Buffer{},
			status:         0,
		}
		ctx.Writer = buf

		ctx.Next()

		bodyBytes := buf.body.Bytes()
		out, encrypted, err := EncryptResponseBody(ctx, bodyBytes)
		if err != nil {
			original.WriteHeader(http.StatusInternalServerError)
			_, _ = original.Write([]byte(`{"message":"response encryption failed"}`))
			return
		}

		// Adjust headers and write back through the original writer.
		if encrypted {
			original.Header().Set("Content-Type", "text/plain")
			original.Header().Set(HeaderEncryptResponse, "1")
			if ctx.GetInt(string(ctxCryptoVersion)) == 2 {
				original.Header().Set(HeaderCryptoVersion, "2")
			}
		}
		// Keep intermediaries from replaying a response with another
		// request's encryption settings.
		original.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
		original.Header().Set("Pragma", "no-cache")
		original.Header().Set("Expires", "0")
		original.Header().Set("Content-Length", strconv.Itoa(len(out)))

		status := buf.status
		if status == 0 {
			status = original.Status()
			if status == 0 {
				status = http.StatusOK
			}
		}
		original.WriteHeader(status)
		_, _ = original.Write(out)
	}
}
