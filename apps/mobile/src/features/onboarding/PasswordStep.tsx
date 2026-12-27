import React, { useRef, useState } from 'react';
import { Pressable, StyleSheet, Text, TextInput, View } from 'react-native';
import { checkPassword } from './passwordPolicy';

export default function PasswordStep({
  next,
  onActivity,
}: {
  next: () => void;
  onActivity: () => void;
}) {
  const first = useRef('');
  const second = useRef('');
  const [visible, reveal] = useState(false);
  const [check, update] = useState(() => checkPassword('', ''));
  const accepted = check.status === 'match';
  const strength =
    check.status === 'short' || check.status === 'common'
      ? 'Strength estimate: weak'
      : check.status === 'long' || check.status === 'invalid'
      ? ''
      : check.length >= 24
      ? 'Length: 24+ characters'
      : 'Minimum length met';

  React.useEffect(
    () => () => {
      first.current = '';
      second.current = '';
    },
    [],
  );

  return (
    <View style={styles.stack}>
      {[first, second].map((field, i) => {
        const label =
          i === 0 ? 'Sample master password' : 'Confirm sample password';
        return (
          <View key={label}>
            <Text style={styles.label}>{label}</Text>
            <TextInput
              accessibilityLabel={label}
              style={styles.input}
              autoComplete="off"
              importantForAutofill="noExcludeDescendants"
              textContentType="none"
              autoCapitalize="none"
              autoCorrect={false}
              spellCheck={false}
              secureTextEntry={!visible}
              value={field.current}
              onChangeText={text => {
                onActivity();
                field.current = text;
                update(checkPassword(first.current, second.current));
              }}
            />
          </View>
        );
      })}
      <Pressable
        accessibilityRole="switch"
        accessibilityState={{ checked: visible }}
        accessibilityLabel="Show passwords"
        onPress={() => reveal(!visible)}
        style={styles.toggle}
      >
        <Text style={styles.accent}>
          {visible ? 'Hide passwords' : 'Show passwords'}
        </Text>
      </Pressable>
      {!!strength && <Text style={styles.accent}>{strength}</Text>}
      <Text accessibilityLiveRegion="polite" style={styles.label}>
        {check.message}
      </Text>
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Next"
        accessibilityState={{ disabled: !accepted }}
        disabled={!accepted}
        onPress={() => {
          if (accepted) next();
        }}
        style={[styles.button, !accepted && styles.disabled]}
      >
        <Text style={styles.dark}>Next</Text>
      </Pressable>
    </View>
  );
}

const styles = StyleSheet.create({
  stack: { alignSelf: 'stretch', gap: 12 },
  label: { color: '#EDF7FA', fontSize: 16, lineHeight: 22 },
  input: {
    backgroundColor: '#1C303B',
    color: 'white',
    padding: 14,
    borderRadius: 12,
    fontSize: 17,
    marginTop: 6,
  },
  accent: { color: '#87E6CC', fontSize: 16 },
  toggle: { paddingVertical: 12, alignSelf: 'flex-start' },
  button: {
    alignSelf: 'flex-start',
    backgroundColor: '#87E6CC',
    borderRadius: 24,
    paddingHorizontal: 24,
    paddingVertical: 14,
  },
  disabled: { opacity: 0.5 },
  dark: { color: '#101D25', fontWeight: '700' },
});
