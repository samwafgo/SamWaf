package response

import (
	"bytes"
	"encoding/json"
)

// toGenericJSON 把任意值转成 map[string]interface{} / []interface{} / 标量。
// 版本改写只操作这个通用结构：改写方法不必知道原始类型，
// 也不会因为字段增删在不同结构体之间失配。
//
// 必须用 UseNumber：默认的 interface{} 解码会把所有数字变成 float64，
// 而 SamWaf 的雪花 ID 超过 2^53，先解成 float64 再重新序列化会安静地改掉末几位。
// 这里只做形状改写，一个字节的数字都不该被改动。
func toGenericJSON(data interface{}) (interface{}, error) {
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var generic interface{}
	if err := decoder.Decode(&generic); err != nil {
		return nil, err
	}
	return generic, nil
}

// asObject 只对 JSON 对象执行改写，其余类型原样返回。
func asObject(data interface{}) (map[string]interface{}, bool) {
	obj, ok := data.(map[string]interface{})
	return obj, ok
}

// deleteKeys 从 JSON 对象里删除字段；字段不存在时是无操作，
// 方便多个版本的改写叠加作用于同一响应。
func deleteKeys(data interface{}, keys ...string) {
	obj, ok := asObject(data)
	if !ok {
		return
	}
	for _, key := range keys {
		delete(obj, key)
	}
}

// deleteKeysFromItems 删除 JSON 对象中某个数组字段里每一项的指定字段。
// 用于「列表接口在某个日期之前没有这些逐条字段」的场景。
func deleteKeysFromItems(data interface{}, listKey string, keys ...string) {
	obj, ok := asObject(data)
	if !ok {
		return
	}
	items, ok := obj[listKey].([]interface{})
	if !ok {
		return
	}
	for _, item := range items {
		for _, key := range keys {
			if obj, ok := asObject(item); ok {
				delete(obj, key)
			}
		}
	}
}
