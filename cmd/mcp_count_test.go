package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestCountInstancesIncomplete(t *testing.T) {
	for _, test := range []string{"repeat", "invalid cursor", "missing page", "missing list", "fail second", "cancel", "limit"} {
		t.Run(test, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n := 0
			got, err := countInstances(ctx, map[string]any{"Status": "RUNNING"}, func(q map[string]any) (*map[string]any, error) {
				n++
				if q["Status"] != "RUNNING" || n > 1000 {
					t.Fatal("changed filter or page budget exceeded")
				}
				r := map[string]any{"Instances": []any{}, "NextToken": "private-cursor"}
				switch test {
				case "invalid cursor":
					r["NextToken"] = 42
				case "missing page":
					return nil, nil
				case "missing list":
					delete(r, "Instances")
				case "fail second":
					if n > 1 {
						return nil, errors.New("request failed: private-cursor")
					}
				case "cancel":
					cancel()
				case "limit":
					r["NextToken"] = strconv.Itoa(n)
				}
				return &map[string]any{"Result": r}, nil
			})
			if got != nil || err == nil || strings.Contains(err.Error(), "private-cursor") {
				t.Fatalf("unexpected partial result %v, %v", got, err)
			}
			if test == "cancel" && !errors.Is(err, context.Canceled) || test == "limit" && n != 1000 || test == "repeat" && n != 2 {
				t.Fatalf("unexpected termination %d: %v", n, err)
			}
		})
	}
}
func TestCountInstancesEmpty(t *testing.T) {
	got, err := countInstances(t.Context(), nil, func(q map[string]any) (*map[string]any, error) {
		return &map[string]any{"Result": map[string]any{"Instances": []any{}, "NextToken": ""}}, nil
	})
	if err != nil || got["Result"].(map[string]any)["TotalCount"] != 0 {
		t.Fatalf("empty result %v: %v", got, err)
	}
	for _, p := range []map[string]any{{"MaxResults": json.Number("0")}, {"MaxResults": json.Number("101")}, {"Status": 42}, {"NextToken": "token"}, {"Action": "DeleteInstance"}} {
		if validCountParams(p) {
			t.Fatal("unexpected parameters accepted")
		}
	}
}
