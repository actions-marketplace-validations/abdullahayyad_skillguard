class_name Inventory
extends RefCounted

signal item_added(item_id: String, count: int)
signal item_removed(item_id: String, count: int)
signal inventory_full

const MAX_SLOTS := 8
const MAX_STACK := 99

var _slots: Dictionary = {}


func add_item(item_id: String, count: int = 1) -> bool:
	if count <= 0:
		return false
	if not _slots.has(item_id) and _slots.size() >= MAX_SLOTS:
		inventory_full.emit()
		return false
	var current: int = _slots.get(item_id, 0)
	_slots[item_id] = min(current + count, MAX_STACK)
	item_added.emit(item_id, _slots[item_id] - current)
	return true


func remove_item(item_id: String, count: int = 1) -> bool:
	if not _slots.has(item_id) or _slots[item_id] < count:
		return false
	_slots[item_id] -= count
	if _slots[item_id] == 0:
		_slots.erase(item_id)
	item_removed.emit(item_id, count)
	return true


func get_count(item_id: String) -> int:
	return _slots.get(item_id, 0)


func slot_count() -> int:
	return _slots.size()
