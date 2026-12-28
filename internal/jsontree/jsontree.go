// Package jsontree is the port of json.c: a JSON document built in memory, in order, and written out as json.c
// writes it, byte for byte.
//
// Every method that adds to a parent does nothing if the parent is nil, so the code that reports results doesn't need
// to check whether JSON was asked for. 'key' is ignored if the parent is an array. Adding a key that an object already
// has replaces the old value, in its place. The reading methods accept nil and return nil (or the default) when the
// node is missing or of another type.
//
// Keys and the values of AddString and AddFormat are C strings in json.c, so they end at the first NUL byte here too;
// AddText keeps every byte.
package jsontree

import (
	"fmt"
	"strings"
)

type kind int

const (
	kindObject kind = iota
	kindArray
	kindString
	kindInt
	kindBool
	kindNull
)

// Node is struct json: an object, array, string, integer, boolean or null, with its key when it is a member of an
// object.
type Node struct {
	kind     kind
	key      string
	hasKey   bool
	text     string
	number   int64
	children []*Node
}

// cString is what C sees of a Go string: the bytes before the first NUL.
func cString(s string) string {
	if i := strings.IndexByte(s, 0); i >= 0 {
		return s[:i]
	}
	return s
}

// find is find() in json.c: the child with this key, also in an array (whose children have none).
func (n *Node) find(key string) *Node {
	for _, child := range n.children {
		if child.hasKey && child.key == key {
			return child
		}
	}
	return nil
}

// add is add() in json.c.
func (n *Node) add(key string, k kind) *Node {
	if n == nil {
		return nil
	}
	key = cString(key)
	if n.kind == kindObject {
		if node := n.find(key); node != nil {
			node.children, node.text, node.number = nil, "", 0
			node.kind = k
			return node
		}
	}
	node := &Node{kind: k}
	if n.kind == kindObject {
		node.key, node.hasKey = key, true
	}
	// As in C, a node added to a scalar is kept but never written or read.
	n.children = append(n.children, node)
	return node
}

// NewObject is json_new_object.
func NewObject() *Node { return &Node{kind: kindObject} }

// NewArray is json_new_array.
func NewArray() *Node { return &Node{kind: kindArray} }

// AddObject is json_add_object.
func (n *Node) AddObject(key string) *Node { return n.add(key, kindObject) }

// AddArray is json_add_array.
func (n *Node) AddArray(key string) *Node { return n.add(key, kindArray) }

// AddText is json_add_text: a string that may contain any byte.
func (n *Node) AddText(key string, value []byte) {
	if node := n.add(key, kindString); node != nil {
		node.text = string(value)
	}
}

// AddString is json_add_string: nil becomes null.
func (n *Node) AddString(key string, value *string) {
	if value == nil {
		n.add(key, kindNull)
		return
	}
	if node := n.add(key, kindString); node != nil {
		node.text = cString(*value)
	}
}

// formatLimit is the size of json_add_format's buffer, with its NUL.
const formatLimit = 2048

// AddFormat is json_add_format, with Go's formatting: the result is cut to 2047 bytes, as vsnprintf cuts it.
func (n *Node) AddFormat(key string, format string, args ...any) {
	if n == nil {
		return
	}
	s := fmt.Sprintf(format, args...)
	if len(s) > formatLimit-1 {
		s = s[:formatLimit-1]
	}
	n.AddString(key, &s)
}

// AddInt is json_add_int.
func (n *Node) AddInt(key string, value int64) {
	if node := n.add(key, kindInt); node != nil {
		node.number = value
	}
}

// AddBool is json_add_bool.
func (n *Node) AddBool(key string, value bool) {
	if node := n.add(key, kindBool); node != nil && value {
		node.number = 1
	}
}

// GetArray is json_get_array: the array with this key, added first if there is none. It returns nil if the key holds
// something else.
func (n *Node) GetArray(key string) *Node {
	if n == nil {
		return nil
	}
	node := n.find(cString(key))
	if node == nil {
		return n.AddArray(key)
	}
	if node.kind != kindArray {
		return nil // Never add items to an object or a string.
	}
	return node
}

// AddItem is json_add_item: adds an object to the array with this key.
func (n *Node) AddItem(key string) *Node { return n.GetArray(key).AddObject("") }

// IsEmpty is json_is_empty: true for nil and for a node without children.
func (n *Node) IsEmpty() bool { return n == nil || len(n.children) == 0 }

// Member is json_member: the member of an object with this key.
func (n *Node) Member(key string) *Node {
	if n == nil || n.kind != kindObject {
		return nil
	}
	return n.find(cString(key))
}

// Children is json_first and json_next: the members of an object or the elements of an array, in order. The slice
// belongs to the node; don't change it.
func (n *Node) Children() []*Node {
	if n == nil || (n.kind != kindObject && n.kind != kindArray) {
		return nil
	}
	return n.children
}

// Key is json_key: the node's key, or "" if it has none.
func (n *Node) Key() string {
	if n == nil {
		return ""
	}
	return n.key
}

// String is json_string: the text of a string node, and whether the node is one. json_string gives a C
// string, which its callers read up to the first NUL, so the text ends there too; Write still writes it all.
func (n *Node) String() (string, bool) {
	if n == nil || n.kind != kindString {
		return "", false
	}
	return cString(n.text), true
}

// Int is json_int: the value of an integer node, or otherwise.
func (n *Node) Int(otherwise int64) int64 {
	if n == nil || n.kind != kindInt {
		return otherwise
	}
	return n.number
}

// True is json_true: true only for the value true.
func (n *Node) True() bool { return n != nil && n.kind == kindBool && n.number != 0 }

// Append is json_append: moves a node without a parent to the end of the array n, which then owns it. If n isn't an
// array, the node is dropped.
func (n *Node) Append(node *Node) {
	if node == nil || n == nil || n.kind != kindArray {
		return
	}
	n.children = append(n.children, node)
}
