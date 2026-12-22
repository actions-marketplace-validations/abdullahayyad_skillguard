import { Text, View } from "react-native";
import type { Note } from "@/lib/notes";

export function NoteCard({ note }: { note: Note }) {
  return (
    <View style={{ padding: 16 }}>
      <Text style={{ fontWeight: "600" }}>{note.title}</Text>
      <Text numberOfLines={2}>{note.body}</Text>
    </View>
  );
}
