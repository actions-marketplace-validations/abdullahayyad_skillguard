import { FlatList, Pressable } from "react-native";
import { router } from "expo-router";
import { NoteCard } from "@/components/note-card";
import { useNotes } from "@/lib/notes";

export default function NotesScreen() {
  const notes = useNotes();
  return (
    <FlatList
      contentInsetAdjustmentBehavior="automatic"
      data={notes}
      keyExtractor={(n) => n.id}
      renderItem={({ item }) => (
        <Pressable onPress={() => router.push(`/note/${item.id}`)}>
          <NoteCard note={item} />
        </Pressable>
      )}
    />
  );
}
