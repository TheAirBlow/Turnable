package common

import "encoding/json"

// MergePatch applies an RFC 7396 JSON merge patch to target
func MergePatch(target, patch json.RawMessage) (json.RawMessage, error) {
	var t, p any
	if len(target) > 0 {
		if err := json.Unmarshal(target, &t); err != nil {
			return nil, err
		}
	}
	if err := json.Unmarshal(patch, &p); err != nil {
		return nil, err
	}

	return json.Marshal(mergeValue(t, p))
}

// mergeValue merges patch value p into target value t
func mergeValue(t, p any) any {
	pm, ok := p.(map[string]any)
	if !ok {
		return p
	}

	tm, ok := t.(map[string]any)
	if !ok {
		tm = map[string]any{}
	}
	for k, v := range pm {
		if v == nil {
			delete(tm, k)
			continue
		}
		tm[k] = mergeValue(tm[k], v)
	}

	return tm
}
