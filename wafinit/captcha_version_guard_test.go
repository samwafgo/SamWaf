package wafinit

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Рантайм читает шаблоны капчи с диска (data/captcha, data/capjs) через
// CheckAndReleaseDataset: при совпадении версий файлы НЕ обновляются.
// Поэтому любое изменение index.html обязано увеличивать version, иначе
// на проде новые локализации не выгрузятся.
func TestCaptchaDatasetVersionsBumped(t *testing.T) {
	cases := []struct {
		name      string
		dir       string
		min       [3]int
		wantRuSub string
	}{
		{"captcha", "captcha", [3]int{1, 0, 4}, `data-lang="ru"`},
		{"capjs", "capjs", [3]int{1, 0, 2}, `data-lang="ru"`},
	}
	for _, tc := range cases {
		verPath := filepath.Join("..", "cmd", "samwaf", "exedata", tc.dir, "version")
		raw, err := os.ReadFile(verPath)
		if err != nil {
			t.Fatalf("%s: read version failed: %v", tc.name, err)
		}
		if len(raw) == 0 || strings.ContainsAny(string(raw), "\r\n") {
			t.Fatalf("%s: version must be non-empty without newline, got %q", tc.name, string(raw))
		}
		parts := strings.Split(string(raw), ".")
		if len(parts) != 3 {
			t.Fatalf("%s: version %q is not X.Y.Z", tc.name, string(raw))
		}
		var got [3]int
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil {
				t.Fatalf("%s: version %q part %q not numeric: %v", tc.name, string(raw), p, err)
			}
			got[i] = n
		}
		if got[0] < tc.min[0] ||
			(got[0] == tc.min[0] && got[1] < tc.min[1]) ||
			(got[0] == tc.min[0] && got[1] == tc.min[1] && got[2] < tc.min[2]) {
			t.Errorf("%s: version %s < required %d.%d.%d (dataset will not refresh on prod)",
				tc.name, string(raw), tc.min[0], tc.min[1], tc.min[2])
		}
		htmlPath := filepath.Join("..", "cmd", "samwaf", "exedata", tc.dir, "index.html")
		if st, err := os.Stat(htmlPath); err != nil || st.Size() == 0 {
			t.Fatalf("%s: index.html missing or empty: %v", tc.name, err)
		}
		html, err := os.ReadFile(htmlPath)
		if err != nil {
			t.Fatalf("%s: read index.html failed: %v", tc.name, err)
		}
		if tc.wantRuSub != "" && !strings.Contains(string(html), tc.wantRuSub) {
			t.Errorf("%s: index.html lacks Russian localization marker %q", tc.name, tc.wantRuSub)
		}
		// Проверка порядка версии для ясности диагностики.
		if got[0] == tc.min[0] && got[1] == tc.min[1] && got[2] == tc.min[2] {
			t.Logf("%s: version %s as required", tc.name, string(raw))
		} else {
			t.Logf("%s: version %s above minimum %s", tc.name, string(raw), fmt.Sprintf("%d.%d.%d", tc.min[0], tc.min[1], tc.min[2]))
		}
	}
}
