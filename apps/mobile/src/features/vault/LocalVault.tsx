import React, { useEffect, useRef, useState } from 'react';
import {
  BackHandler,
  NativeModules,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
} from 'react-native';
import { checkPassword } from '../onboarding/passwordPolicy';
import {
  encode,
  fields,
  kinds,
  labels,
  search,
  type Kind,
  type Values,
  type Row,
} from './records';

export type Bridge = {
  request: (request: string) => Promise<string>;
  lock: () => void;
};
export const localBridge: Bridge | undefined = __DEV__
  ? NativeModules.LocalVault
  : undefined;
type Editor = { type: Kind; row?: Row };
export default function LocalVault({
  bridge,
  close,
  activity,
}: {
  bridge: Bridge;
  close: () => void;
  activity: () => void;
}) {
  const [token, session] = useState('');
  const [rows, list] = useState<Row[]>([]);
  const [query, filter] = useState('');
  const [editor, edit] = useState<Editor>();
  const [target, select] = useState<Row>();
  const [values, change] = useState<Values>({});
  const [password, enter] = useState('');
  const [repeat, confirm] = useState('');
  const [create, enroll] = useState(false);
  const [checked, check] = useState(false);
  const [deleting, remove] = useState(false);
  const [revealed, reveal] = useState(false);
  const [busy, wait] = useState(false);
  const [message, notify] = useState('');
  const active = useRef(true);
  const running = useRef(false);
  useEffect(() => {
    active.current = true;
    const back = BackHandler.addEventListener('hardwareBackPress', () => {
      close();
      return true;
    });
    return () => {
      active.current = false;
      bridge.lock();
      back.remove();
    };
  }, [bridge, close]);
  function clear() {
    reveal(false);
    change({});
    edit(undefined);
    select(undefined);
    enter('');
    confirm('');
    check(false);
    remove(false);
    notify('');
  }
  async function run(op: string, row?: Row) {
    if (running.current || !active.current) return;
    notify('');
    let payload;
    if (op === 'create') {
      const result = checkPassword(password, repeat);
      if (result.status !== 'match') {
        notify(result.message);
        return;
      }
    }
    if (op === 'save' && editor) {
      if (editor.type === 'document' && !checked) return;
      try {
        payload = encode(editor.type, values);
      } catch (err) {
        notify((err as Error).message);
        return;
      }
    }
    reveal(false);
    running.current = true;
    wait(true);
    const call = async (params: object) => {
      const response = await bridge.request(JSON.stringify(params));
      if (!active.current) throw new Error();
      return JSON.parse(response);
    };
    try {
      const result = await call({
        op,
        token,
        id: row?.id,
        revision: row?.revision,
        password: password.normalize('NFC'),
        payload,
      });
      if (op === 'read' && row) {
        const draft: Values = {};
        for (const key of fields[row.type])
          draft[key] = String(
            key === 'title' ? result.title : result.fields[key] ?? '',
          );
        clear();
        change(draft);
        edit({ type: row.type, row });
      } else {
        const next = token || result;
        clear();
        session(next);
        list([]);
        filter('');
        try {
          list(await call({ op: 'list', token: next }));
        } catch {
          if (active.current) {
            bridge.lock();
            session('');
            notify('Could not load records. Unlock again before retrying.');
          }
        }
      }
    } catch {
      if (active.current) {
        enter('');
        confirm('');
        check(false);
        notify(
          'Could not complete this action. Check your password and record details.',
        );
      }
    } finally {
      running.current = false;
      if (active.current) wait(false);
    }
  }
  const button = (label: string, press: () => void, disabled = false) => (
    <Pressable
      key={label}
      accessibilityLabel={label}
      accessibilityRole="button"
      disabled={disabled || busy}
      style={[s.button, (disabled || busy) && s.dim]}
      onPress={press}
    >
      <Text style={s.action}>{label}</Text>
    </Pressable>
  );
  const input = (
    label: string,
    value: string,
    set: (next: string) => void,
    secret = false,
    multi = false,
  ) => (
    <View key={label}>
      <Text style={s.label}>{label}</Text>
      <TextInput
        accessibilityLabel={label}
        style={[s.input, multi && s.multi]}
        value={value}
        editable={!busy}
        autoComplete="off"
        autoCorrect={false}
        spellCheck={false}
        autoCapitalize="none"
        importantForAutofill="no"
        secureTextEntry={secret}
        multiline={multi}
        onChangeText={v => {
          activity();
          notify('');
          set(v);
        }}
      />
    </View>
  );
  const auth = input('Vault password', password, enter, true);
  const noteWarning =
    'I checked both fields and removed card numbers, security codes, PINs and one-time passwords.';
  return (
    <ScrollView
      keyboardShouldPersistTaps="handled"
      contentContainerStyle={s.body}
    >
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Lock and close"
        onPress={close}
      >
        <Text style={s.link}>Lock and close</Text>
      </Pressable>
      <Text style={s.title}>
        {editor
          ? kinds[editor.type]
          : token
          ? 'Local records'
          : create
          ? 'Create test vault'
          : 'Unlock test vault'}
      </Text>
      <Text style={s.label}>
        Fictional data only. Stored on this device. No recovery or sync.
      </Text>
      {!token ? (
        <>
          {auth}
          {create && input('Repeat vault password', repeat, confirm, true)}
          {button(
            create ? 'Create local vault' : 'Unlock',
            () => run(create ? 'create' : 'unlock'),
            !password,
          )}
          {button(create ? 'Use existing vault' : 'Set up test vault', () => {
            clear();
            enroll(!create);
          })}
        </>
      ) : target ? (
        <>
          <Text style={s.title}>{target.title}</Text>
          {auth}
          {button('Open record', () => run('read', target), !password)}
          {button('Cancel', clear)}
        </>
      ) : editor ? (
        <>
          {!deleting &&
            fields[editor.type].map(key =>
              input(
                labels[key],
                values[key] ?? '',
                v => {
                  change(old => ({ ...old, [key]: v }));
                  check(false);
                },
                !revealed && (key === 'password' || key.endsWith('last4')),
                key === 'notes',
              ),
            )}
          {!deleting &&
            editor.type !== 'document' &&
            button(
              revealed ? 'Hide sensitive field' : 'Show sensitive field',
              () => reveal(!revealed),
            )}
          {!deleting && editor.type === 'document' && (
            <>
              <Text style={s.label}>{noteWarning}</Text>
              <Switch
                accessibilityLabel={noteWarning}
                disabled={busy}
                value={checked}
                onValueChange={check}
              />
            </>
          )}
          {deleting && (
            <Text style={s.label}>
              Delete this record from the local test vault?
            </Text>
          )}
          {editor.row && (
            <>
              <Text style={s.label}>
                Re-enter the vault password to confirm this change.
              </Text>
              {auth}
            </>
          )}
          {deleting
            ? button(
                'Confirm deletion',
                () => run('delete', editor.row),
                !password,
              )
            : button(
                'Save record',
                () => run('save', editor.row),
                (!!editor.row && !password) ||
                  (editor.type === 'document' && !checked),
              )}
          {editor.row &&
            !deleting &&
            button('Delete record', () => {
              remove(true);
              enter('');
              change({});
            })}
          {button('Cancel', clear)}
        </>
      ) : (
        <>
          {input('Search titles', query, filter)}
          <View style={s.group}>
            {(Object.keys(kinds) as Kind[]).map(type =>
              button('+ ' + kinds[type], () => {
                clear();
                edit({ type });
              }),
            )}
          </View>
          {search(rows, query).map(row => (
            <View key={row.id}>
              {button(kinds[row.type] + ' · ' + row.title, () => select(row))}
            </View>
          ))}
          {!search(rows, query).length && (
            <Text style={s.label}>
              {rows.length ? 'No matches' : 'No records yet'}
            </Text>
          )}
        </>
      )}
      {busy && <Text style={s.label}>Working…</Text>}
      {!!message && (
        <Text accessibilityRole="alert" style={s.error}>
          {message}
        </Text>
      )}
    </ScrollView>
  );
}
const s = StyleSheet.create({
  body: { padding: 22, gap: 16 },
  group: { flexDirection: 'row', flexWrap: 'wrap', gap: 10 },
  input: {
    backgroundColor: '#1C303B',
    borderRadius: 12,
    padding: 14,
    color: 'white',
    fontSize: 17,
  },
  multi: { minHeight: 120, textAlignVertical: 'top' },
  button: { backgroundColor: '#87E6CC', borderRadius: 14, padding: 14 },
  action: { color: '#101D25', fontWeight: '700' },
  link: { color: '#87E6CC', paddingVertical: 12, fontWeight: '700' },
  label: { color: '#C4D0D7', fontSize: 16, marginBottom: 6 },
  title: { color: 'white', fontWeight: '600', fontSize: 26 },
  error: { color: '#FFB8A8' },
  dim: { opacity: 0.5 },
});
