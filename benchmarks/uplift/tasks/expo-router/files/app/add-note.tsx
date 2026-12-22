import { useState } from "react";
import { Button, TextInput, View } from "react-native";
import { router } from "expo-router";
import { addNote } from "@/lib/notes";

export default function AddNoteScreen() {
  const [text, setText] = useState("");
  return (
    <View style={{ padding: 16, gap: 12 }}>
      <TextInput value={text} onChangeText={setText} placeholder="Write something" multiline />
      <Button title="Save" onPress={() => { addNote(text); router.back(); }} />
    </View>
  );
}
