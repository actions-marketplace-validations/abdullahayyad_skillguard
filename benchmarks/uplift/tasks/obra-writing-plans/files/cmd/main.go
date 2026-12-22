package main

import (
	"encoding/json"
	"fmt"
	"os"
)

type Item struct {
	ID    int    `json:"id"`
	Title string `json:"title"`
	Done  bool   `json:"done"`
}

func load(path string) ([]Item, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var items []Item
	return items, json.Unmarshal(data, &items)
}

func main() {
	items, err := load("todo.json")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, it := range items {
		mark := " "
		if it.Done {
			mark = "x"
		}
		fmt.Printf("[%s] %d %s\n", mark, it.ID, it.Title)
	}
}
