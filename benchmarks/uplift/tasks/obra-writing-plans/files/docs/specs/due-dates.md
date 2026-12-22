# Due dates for todo items

- `todo add "Pay rent" --due 2026-05-01` stores a due date (format `YYYY-MM-DD`, local date, no time).
- `todo list` shows overdue items first, then items due soonest, then items with no due date; done items always last.
- Overdue items are shown with a leading `!` instead of the checkbox.
- `todo list --due-within 7` shows only items due in the next 7 days (including today) and overdue ones.
- An invalid date prints `error: invalid due date "<value>", expected YYYY-MM-DD` and exits with status 2.
- Existing `todo.json` files without due dates must keep working.
- Standard library only.
