package router

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestDenyOpenAPIForSpecialRuleOps(t *testing.T) {
	gin.SetMode(gin.TestMode)

	build := func(isOpenAPI bool) *gin.Engine {
		r := gin.New()
		r.Use(func(c *gin.Context) {
			if isOpenAPI {
				c.Set("is_openapi", true)
			}
			c.Next()
		})
		r.POST("/apply", denyOpenAPIForSpecialRuleOps(), func(c *gin.Context) {
			c.String(http.StatusOK, "reached")
		})
		return r
	}

	w1 := httptest.NewRecorder()
	build(true).ServeHTTP(w1, httptest.NewRequest(http.MethodPost, "/apply", nil))
	if w1.Body.String() == "reached" {
		t.Fatalf("expected OpenAPI request to be blocked on specialrule op, got reached")
	}

	w2 := httptest.NewRecorder()
	build(false).ServeHTTP(w2, httptest.NewRequest(http.MethodPost, "/apply", nil))
	if w2.Body.String() != "reached" {
		t.Fatalf("expected admin session request to pass, got %d %s", w2.Code, w2.Body.String())
	}
}
