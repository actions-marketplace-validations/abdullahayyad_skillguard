extends Control

signal game_started
signal settings_opened

var game_running := false

@onready var start_button: Button = $VBox/StartButton
@onready var settings_button: Button = $VBox/SettingsButton
@onready var settings_panel: Panel = $SettingsPanel


func _ready() -> void:
	start_button.pressed.connect(_on_start_pressed)
	settings_button.pressed.connect(_on_settings_pressed)
	settings_panel.visible = false


func _unhandled_input(event: InputEvent) -> void:
	if event.is_action_pressed("ui_accept") and not game_running:
		_on_start_pressed()
	elif event.is_action_pressed("pause") and settings_panel.visible:
		settings_panel.visible = false


func _on_start_pressed() -> void:
	game_running = true
	game_started.emit()


func _on_settings_pressed() -> void:
	settings_panel.visible = true
	settings_opened.emit()
