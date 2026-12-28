import LocalVault, { localBridge } from '../features/vault/LocalVault';
import PasswordStep from '../features/onboarding/PasswordStep';
import guides from '../../../../shared/preview/onboarding.json';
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

function Dashboard({
  close,
  onActivity,
}: {
  close: () => void;
  onActivity: () => void;
}) {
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
          onActivity();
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
  const [local, openLocal] = useState(false);
  const [preview, show] = useState(false);
  const [guide, setGuide] = useState<{ path: number; index: number } | null>(
    null,
  );
  const path = guide && guides[guide.path];
  const step = guide && path?.steps[guide.index];

  const back = React.useCallback(() => {
    setGuide(current =>
      current && current.index > 0
        ? { ...current, index: current.index - 1 }
        : null,
    );
  }, []);

  useEffect(() => {
    if (!guide) return;
    const listener = BackHandler.addEventListener('hardwareBackPress', () => {
      back();
      return true;
    });
    return () => listener.remove();
  }, [guide, back]);
  const dismiss = React.useCallback(() => {
    setGuide(null);
    openLocal(false);
    show(false);
  }, []);
  const active = local || preview || guide !== null;
  const timer = React.useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  );
  const onActivity = React.useCallback(() => {
    if (!active) return;
    clearTimeout(timer.current);
    timer.current = setTimeout(dismiss, 120_000);
  }, [active, dismiss]);
  useEffect(() => {
    onActivity();
    return () => clearTimeout(timer.current);
  }, [onActivity]);
  useEffect(() => {
    const state = AppState.addEventListener('change', value => {
      if (value !== 'active') dismiss();
    });
    // Android can lose focus while the app remains active.
    const blur = AppState.addEventListener('blur', dismiss);
    return () => {
      state.remove();
      blur.remove();
    };
  }, [dismiss]);
  return (
    <SafeAreaProvider>
      <StatusBar barStyle="light-content" />
      <SafeAreaView style={s.screen} onTouchStart={onActivity}>
        {local && localBridge ? (
          <LocalVault
            bridge={localBridge}
            close={dismiss}
            activity={onActivity}
          />
        ) : preview ? (
          <Dashboard close={dismiss} onActivity={onActivity} />
        ) : guide && path && step ? (
          <ScrollView
            keyboardShouldPersistTaps="handled"
            key={step.heading}
            contentContainerStyle={[s.body, s.intro]}
          >
            <Text style={s.label}>
              {path.title} / {guide.index + 1} of {path.steps.length}
            </Text>
            <Text
              accessibilityLiveRegion="polite"
              accessibilityRole="header"
              style={s.title}
            >
              {step.heading}
            </Text>
            <Text style={s.muted}>{step.body}</Text>
            {guide.path === 0 && guide.index === 0 ? (
              <PasswordStep
                next={() => setGuide({ ...guide, index: 1 })}
                onActivity={onActivity}
              />
            ) : guide.index + 1 < path.steps.length ? (
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Next"
                style={[s.chip, s.active]}
                onPress={() => setGuide({ ...guide, index: guide.index + 1 })}
              >
                <Text style={s.dark}>Next</Text>
              </Pressable>
            ) : (
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Return to welcome"
                style={[s.chip, s.active]}
                onPress={() => setGuide(null)}
              >
                <Text style={s.dark}>Return to welcome</Text>
              </Pressable>
            )}
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Back"
              style={s.chip}
              onPress={back}
            >
              <Text style={s.light}>Back</Text>
            </Pressable>
          </ScrollView>
        ) : (
          <ScrollView contentContainerStyle={[s.body, s.intro]}>
            <Text style={s.label}>ELVIO CARD</Text>
            <Text accessibilityRole="header" style={s.title}>
              Welcome to Elvio
            </Text>
            <Text style={s.muted}>
              Explore the setup guide or browse sample records. The guide does
              not save your password.
            </Text>
            {localBridge && (
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Local test vault"
                style={s.chip}
                onPress={() => openLocal(true)}
              >
                <Text style={s.light}>Local test vault</Text>
              </Pressable>
            )}
            {guides.map((item, i) => (
              <Pressable
                key={item.title}
                accessibilityRole="button"
                accessibilityLabel={item.title}
                onPress={() => setGuide({ path: i, index: 0 })}
                style={[s.chip, i === 0 && s.active]}
              >
                <Text style={i === 0 ? s.dark : s.light}>{item.title}</Text>
              </Pressable>
            ))}
            <Pressable
              style={s.chip}
              accessibilityRole="button"
              accessibilityLabel="View samples"
              onPress={() => show(true)}
            >
              <Text style={s.light}>View samples</Text>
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
