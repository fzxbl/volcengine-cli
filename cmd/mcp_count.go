package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
)

// Bound the approved scan and keep routing, page cursors and credentials out
// of user-supplied filters. A missing MaxResults uses the API default.
func validCountParams(params map[string]any) bool {
	for name, value := range params {
		switch name {
		case "MaxResults":
			n, ok := value.(json.Number)
			size, err := n.Int64()
			if !ok || err != nil || size < 1 || size > 100 {
				return false
			}
		case "ProjectName", "Status":
			if v, ok := value.(string); !ok || v == "" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func countInstances(ctx context.Context, params map[string]any, fetch func(map[string]any) (*map[string]any, error)) (map[string]any, error) {
	seen := make(map[string]bool)
	var cursor string
	var total int
	for page := 1; page <= 1000; page++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		query := make(map[string]any, len(params)+1)
		maps.Copy(query, params)
		if cursor != "" {
			query["NextToken"] = cursor
		}
		data, err := fetch(query)
		if err != nil || data == nil {
			// SDK errors may include a request URL containing the cursor.
			return nil, errors.New("ECS page request failed; count unavailable")
		}
		result, _ := (*data)["Result"].(map[string]any)
		instances, ok := result["Instances"].([]any)
		if !ok {
			return nil, errors.New("missing ECS instances; count unavailable")
		}
		total += len(instances)
		next, present := result["NextToken"]
		if !present || next == nil || next == "" {
			return map[string]any{"Result": map[string]any{"TotalCount": total, "Pages": page}}, nil
		}
		cursor, ok = next.(string)
		if !ok || seen[cursor] {
			return nil, errors.New("invalid ECS page cursor; count unavailable")
		}
		seen[cursor] = true
	}
	return nil, errors.New("ECS page limit reached; count unavailable")
}
