import { ScrollView, Text } from "react-native";
import { useLocalSearchParams } from "expo-router";
import { useNote } from "@/lib/notes";

export default function NoteScreen() {
  const { id } = useLocalSearchParams<{ id: string }>();
  const note = useNote(id);
  return (
    <ScrollView contentInsetAdjustmentBehavior="automatic" style={{ padding: 16 }}>
      <Text style={{ fontSize: 17 }}>{note?.body}</Text>
    </ScrollView>
  );
}
