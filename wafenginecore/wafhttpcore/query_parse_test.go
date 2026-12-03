package wafhttpcore

import "testing"

func TestParseRawQueryForDetection(t *testing.T) {
	t.Run("preserve_encoded_amp_and_eq_boundaries", func(t *testing.T) {
		vals, amb := ParseRawQueryForDetection("name=zjsecpc&pass=Wot%26%5Emjs37%401%3D2&code=6686")
		if amb {
			t.Fatalf("合法 query 不应标记 ambiguous")
		}
		if got := vals.Get("pass"); got != "Wot&^mjs37@1=2" {
			t.Fatalf("pass 解码不对: got=%q", got)
		}
		if got := vals.Get("name"); got != "zjsecpc" {
			t.Fatalf("name 不对: got=%q", got)
		}
	})

	t.Run("double_and_triple_url_encoding", func(t *testing.T) {
		vals, amb := ParseRawQueryForDetection("name=admin%2527%2520OR%2520%25271%2527%253D%25271")
		if amb {
			t.Fatalf("合法双编码 query 不应标记 ambiguous")
		}
		if got := vals.Get("name"); got != "admin' OR '1'='1" {
			t.Fatalf("双编码未完整归一化: got=%q", got)
		}
	})

	t.Run("hpp_multi_values_preserved", func(t *testing.T) {
		vals, amb := ParseRawQueryForDetection("id=1&id=1%27%20UNION%20SELECT%201,2--")
		if amb {
			t.Fatalf("HPP 多值合法 query 不应标记 ambiguous")
		}
		if len(vals["id"]) != 2 || vals["id"][1] != "1' UNION SELECT 1,2--" {
			t.Fatalf("HPP 多值丢失: got=%v", vals["id"])
		}
	})

	t.Run("malformed_percent_marks_ambiguous", func(t *testing.T) {
		vals, amb := ParseRawQueryForDetection("pass=1%27%20UNION%20SELECT%201--&pad=%")
		if !amb {
			t.Fatalf("含非法百分号的 query 必须标记 ambiguous=true")
		}
		if got := vals.Get("pass"); got != "1' UNION SELECT 1--" {
			t.Fatalf("宽松拆参应保留有效字段: got=%q", got)
		}
	})

	t.Run("semicolon_separator_marks_ambiguous", func(t *testing.T) {
		_, amb := ParseRawQueryForDetection("a=1;b=2")
		if !amb {
			t.Fatalf("含分号的 query 必须标记 ambiguous=true")
		}
	})
}
