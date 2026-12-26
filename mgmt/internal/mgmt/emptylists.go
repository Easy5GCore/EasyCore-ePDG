package mgmt

import (
	"encoding/json"
	"reflect"
)

var marshalerType = reflect.TypeFor[json.Marshaler]()

// emptyLists returns v with every nil slice inside it (struct fields, slice
// elements, map values, pointers and interfaces, at any depth) replaced by an
// empty one, so a list the API serves is [] and never null: the pages read
// .length and .map on them. A nil pointer, map or interface stays null (it
// means "not there", e.g. pending_confirm). []byte and types with their own
// MarshalJSON (json.RawMessage) are left alone.
func emptyLists(v any) any {
	if v == nil {
		return nil
	}
	rv := reflect.ValueOf(v)
	p := reflect.New(rv.Type())
	p.Elem().Set(rv)
	fill(p.Elem(), 0)
	return p.Elem().Interface()
}

func fill(v reflect.Value, depth int) {
	if depth > 32 || !v.IsValid() {
		return
	}
	t := v.Type()
	if t.Implements(marshalerType) || reflect.PointerTo(t).Implements(marshalerType) && t.Kind() != reflect.Struct {
		return
	}
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			fill(v.Elem(), depth+1)
		}
	case reflect.Interface:
		if v.IsNil() {
			return
		}
		inner := v.Elem()
		c := reflect.New(inner.Type()).Elem()
		c.Set(inner)
		fill(c, depth+1)
		if v.CanSet() {
			v.Set(c)
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Field(i); t.Field(i).IsExported() && f.CanSet() {
				fill(f, depth+1)
			}
		}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 {
			return
		}
		if v.IsNil() {
			if v.CanSet() {
				v.Set(reflect.MakeSlice(t, 0, 0))
			}
			return
		}
		for i := range v.Len() {
			fill(v.Index(i), depth+1)
		}
	case reflect.Array:
		for i := range v.Len() {
			fill(v.Index(i), depth+1)
		}
	case reflect.Map:
		if v.IsNil() {
			return
		}
		iter := v.MapRange()
		for iter.Next() {
			c := reflect.New(iter.Value().Type()).Elem()
			c.Set(iter.Value())
			fill(c, depth+1)
			v.SetMapIndex(iter.Key(), c)
		}
	}
}
