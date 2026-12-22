export interface Note { id: string; title: string; body: string }

const notes: Note[] = [];
export function useNotes(): Note[] { return notes; }
export function useNote(id: string): Note | undefined { return notes.find((n) => n.id === id); }
export function addNote(body: string): void { notes.unshift({ id: String(Date.now()), title: body.split("\n")[0], body }); }
export function deleteNote(id: string): void { const i = notes.findIndex((n) => n.id === id); if (i >= 0) notes.splice(i, 1); }
