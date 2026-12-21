import React, { useEffect, useState } from 'react';
import {
  AppState,
  BackHandler,
  Pressable,
  ScrollView,
  StatusBar,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { categories, visibleRecords } from '../features/dashboard/preview';

function Dashboard({ close }: { close: () => void }) {
  const [category, select] = useState('All');
  const [query, search] = useState('');
  const [expanded, expand] = useState('');
  const results = visibleRecords(category, query);

  useEffect(() => {
    const back = BackHandler.addEventListener('hardwareBackPress', () => {
      if (expanded) {
        expand('');
      } else {
        close();
      }
      return true;
    });
    return () => back.remove();
  }, [close, expanded]);

  return (
    <ScrollView
      keyboardShouldPersistTaps="handled"
      contentContainerStyle={s.body}
    >
      <View style={s.header}>
        <Text style={s.label}>SAMPLE WALLET</Text>
        <Pressable accessibilityRole="button" onPress={close} style={s.chip}>
          <Text style={s.light}>Close preview</Text>
        </Pressable>
      </View>
      <Text accessibilityRole="header" style={s.title}>
        My wallet
      </Text>
      <TextInput
        accessibilityLabel="Search samples"
        placeholder="Search samples"
        placeholderTextColor="#A3B9C2"
        autoCorrect={false}
        autoComplete="off"
        value={query}
        style={s.input}
        onChangeText={text => {
          search(text);
          expand('');
        }}
      />
      <ScrollView horizontal showsHorizontalScrollIndicator={false}>
        {categories.map(name => (
          <Pressable
            key={name}
            accessibilityLabel={name}
            accessibilityRole="button"
            accessibilityState={{ selected: name === category }}
            style={[s.chip, name === category && s.active]}
            onPress={() => {
              select(name);
              expand('');
            }}
          >
            <Text style={name === category ? s.dark : s.light}>{name}</Text>
          </Pressable>
        ))}
      </ScrollView>
      <Text style={s.muted} accessibilityLiveRegion="polite">
        {results.length === 1 ? '1 item' : results.length + ' items'}
      </Text>
      {results.map(item => {
        const open = expanded === item.title;
        return (
          <Pressable
            accessibilityRole="button"
            accessibilityState={{ expanded: open }}
            key={item.title}
            accessibilityLabel={item.title + ', ' + item.subtitle}
            style={s.card}
            onPress={() => expand(open ? '' : item.title)}
          >
            <View style={s.header}>
              <Text style={s.label}>{item.category.toUpperCase()}</Text>
              <Text style={s.light}>{open ? 'Hide' : 'Details'}</Text>
            </View>
            <Text style={s.name}>{item.title}</Text>
            <Text style={s.muted}>{item.subtitle}</Text>
            {open && <Text style={s.light}>{item.detail}</Text>}
          </Pressable>
        );
      })}
      {!results.length && (
        <Pressable
          style={s.card}
          accessibilityRole="button"
          accessibilityLabel="Clear search and filters"
          onPress={() => {
            search('');
            select('All');
          }}
        >
          <Text style={s.name}>No matches</Text>
          <Text style={s.label}>Clear search and filters</Text>
        </Pressable>
      )}
    </ScrollView>
  );
}

export default function App() {
  const [preview, show] = useState(false);
  useEffect(() => {
    const state = AppState.addEventListener('change', value => {
      if (value !== 'active') {
        show(false);
      }
    });
    return () => state.remove();
  }, []);
  return (
    <SafeAreaProvider>
      <StatusBar barStyle="light-content" />
      <SafeAreaView style={s.screen}>
        {preview ? (
          <Dashboard close={() => show(false)} />
        ) : (
          <ScrollView contentContainerStyle={[s.body, s.intro]}>
            <Text style={s.label}>ELVIO CARD</Text>
            <Text accessibilityRole="header" style={s.title}>
              Wallet preview
            </Text>
            <Text style={s.muted}>
              Explore sample records. Vault setup and storage are disabled.
            </Text>
            <Pressable
              style={[s.chip, s.active]}
              accessibilityRole="button"
              accessibilityLabel="View samples"
              onPress={() => show(true)}
            >
              <Text style={s.dark}>View samples</Text>
            </Pressable>
          </ScrollView>
        )}
      </SafeAreaView>
    </SafeAreaProvider>
  );
}

const s = StyleSheet.create({
  screen: { flex: 1, backgroundColor: '#101D25' },
  intro: { flexGrow: 1, justifyContent: 'center', alignItems: 'flex-start' },
  body: { padding: 22, gap: 16 },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    flexWrap: 'wrap',
  },
  label: {
    color: '#87E6CC',
    letterSpacing: 1.4,
    fontSize: 13,
    fontWeight: '700',
  },
  title: { fontSize: 34, color: 'white', fontWeight: '600' },
  name: { fontSize: 21, color: 'white', fontWeight: '600' },
  muted: { fontSize: 16, lineHeight: 24, color: '#C4D0D7' },
  card: { padding: 20, gap: 9, backgroundColor: '#1C303B', borderRadius: 18 },
  chip: {
    padding: 14,
    borderRadius: 24,
    marginRight: 8,
    backgroundColor: '#253D49',
  },
  active: { backgroundColor: '#87E6CC' },
  dark: { color: '#101D25', fontWeight: '700' },
  light: { color: '#EDF7FA' },
  input: {
    backgroundColor: '#1C303B',
    color: 'white',
    borderRadius: 14,
    padding: 16,
    fontSize: 16,
  },
});
