package admin

import (
	"context"
	"sort"
)

type contextT = context.Context

func sortBy[T any](s []T, key func(T) string) {
	sort.Slice(s, func(i, j int) bool { return key(s[i]) < key(s[j]) })
}
