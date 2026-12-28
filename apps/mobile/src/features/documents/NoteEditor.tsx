import { VaultSession } from '../../core/security/VaultSession';
import React, { useState, useSyncExternalStore } from 'react';
import {
  Button,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from 'react-native';

import { encodeNote, validNote, type Draft } from './notePayload';
type Props = {
  // Change this key for each unlock and each editor opening. Null means locked.
  editorKey: string | null;
  initial?: Draft;
  onActivity: () => void;
  session: VaultSession;
};

export default function NoteEditor(props: Props) {
  const { session } = props;
  const active = useSyncExternalStore(session.subscribe, session.isActive);
  return !active || props.editorKey === null ? null : (
    <Form key={session.generation + ':' + props.editorKey} {...props} />
  );
}

function Form({ initial, session, onActivity }: Props) {
  const [draft, setDraft] = useState(initial ?? { title: '', notes: '' });
  const [checked, confirm] = useState(false);
  const [status, setStatus] = useState<'idle' | 'saving' | 'error' | 'saved'>(
    'idle',
  );
  const busy = status === 'saving';
  const valid = validNote(draft);
  const ready = checked && valid && !busy && status !== 'saved';

  async function submit() {
    if (!ready) return;
    onActivity();
    setStatus('saving');
    try {
      await session.saveNote(encodeNote(draft));
      setDraft({ title: '', notes: '' });
      setStatus('saved');
    } catch {
      setStatus('error');
    }
    confirm(false);
  }

  if (status === 'saved') return <Text>Note saved.</Text>;
  const warning =
    'I checked both fields for card numbers, security codes, PINs and one-time passwords and removed them.';
  return (
    <View style={styles.form}>
      {(['title', 'notes'] as const).map(field => {
        const label = field === 'title' ? 'Title' : 'Note';
        return (
          <View key={field}>
            <Text>
              {label} ({Array.from(draft[field]).length}/
              {field === 'title' ? 128 : 8192})
            </Text>
            <TextInput
              style={styles.input}
              accessibilityLabel={label}
              autoCorrect={false}
              spellCheck={false}
              autoComplete="off"
              editable={!busy}
              multiline={field === 'notes'}
              value={draft[field]}
              onChangeText={value => {
                onActivity();
                confirm(false);
                setStatus('idle');
                setDraft(old => ({ ...old, [field]: value }));
              }}
            />
          </View>
        );
      })}
      <Text>{warning}</Text>
      <Switch
        accessibilityLabel={warning}
        value={checked}
        disabled={busy}
        onValueChange={value => {
          onActivity();
          confirm(value);
        }}
      />
      {status === 'error' && (
        <Text accessibilityRole="alert">
          Could not save. Check the note and try again.
        </Text>
      )}
      <Button
        title={busy ? 'Saving…' : 'Save note'}
        disabled={!ready}
        onPress={submit}
      />
    </View>
  );
}

const styles = StyleSheet.create({
  form: { gap: 12, padding: 16 },
  input: {
    borderWidth: 1,
    borderColor: '#64748b',
    borderRadius: 8,
    padding: 12,
  },
});
