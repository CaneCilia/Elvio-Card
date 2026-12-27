import React from 'react';
import { AppState } from 'react-native';
import Renderer from 'react-test-renderer';
import App from '../src/app/App';
import { visibleRecords } from '../src/features/dashboard/preview';

jest.mock('react-native-safe-area-context', () => {
  const { View } = require('react-native');
  return { SafeAreaProvider: View, SafeAreaView: View };
});

beforeEach(() => {
  jest
    .spyOn(AppState, 'addEventListener')
    .mockClear()
    .mockReturnValue({ remove: jest.fn() });
});
afterEach(() => {
  jest.useRealTimers();
  jest.restoreAllMocks();
});

it('combines category and case-insensitive sample search', () => {
  expect(visibleRecords('Tickets', '')).toHaveLength(2);
  expect(visibleRecords('All', '  mysURU ')[0].category).toBe('Tickets');
  expect(visibleRecords('Identity', 'Visa')).toHaveLength(0);
  expect(visibleRecords('Payments', '0426')[0].title).toBe('Everyday card');
});

it('opens details, clears filters and dismisses samples on background', async () => {
  const listener = jest.spyOn(AppState, 'addEventListener');
  let tree!: Renderer.ReactTestRenderer;
  await Renderer.act(() => {
    tree = Renderer.create(<App />);
  });
  const screen = () => JSON.stringify(tree.toJSON());
  const press = (label: string) => pressButton(tree, label);
  expect(screen()).toContain('Welcome to Elvio');
  expect(screen()).not.toContain('Everyday card');
  await press('View samples');
  await press('Payments');
  expect(screen()).not.toContain('Personal email');
  await press('Everyday card');
  expect(screen()).toContain('Expires 08/29');
  await Renderer.act(() => {
    tree.root
      .findByProps({ accessibilityLabel: 'Search samples' })
      .props.onChangeText('xyz');
  });
  expect(screen()).toContain('No matches');
  await press('Clear search and filters');
  expect(screen()).toContain('Personal email');
  const change = listener.mock.calls.find(call => call[0] === 'change')![1];
  await Renderer.act(() => {
    change('background');
  });
  expect(screen()).toContain('Welcome to Elvio');
  expect(screen()).not.toContain('Personal email');
  await Renderer.act(() => tree.unmount());
});

const pressButton = async (tree: Renderer.ReactTestRenderer, label: string) => {
  const button = tree.root.find(
    node =>
      typeof node.props.onPress === 'function' &&
      node.props.accessibilityLabel?.startsWith(label),
  );
  await Renderer.act(() => {
    button.props.onPress();
  });
};

it.each(['blur', 'inactive'] as const)(
  'discards a visible sample password on %s',
  async event => {
    const listener = jest.spyOn(AppState, 'addEventListener');
    let tree!: Renderer.ReactTestRenderer;
    await Renderer.act(() => {
      tree = Renderer.create(<App />);
    });
    await pressButton(tree, 'Create a vault');
    await pressButton(tree, 'Show passwords');
    const field = () =>
      tree.root.findByProps({ accessibilityLabel: 'Sample master password' })
        .props;
    await Renderer.act(() => {
      field().onChangeText('A sample phrase');
    });
    expect(field().value).toBe('A sample phrase');
    const change = listener.mock.calls.find(call => call[0] === 'change')![1];
    await Renderer.act(() => {
      if (event === 'blur') {
        const blur = listener.mock.calls.find(call => call[0] === 'blur')![1];
        blur();
      } else {
        change('inactive');
      }
      change('active');
    });
    expect(JSON.stringify(tree.toJSON())).toContain('Welcome to Elvio');
    await pressButton(tree, 'Create a vault');
    expect(field().value).toBe('');
    expect(field().secureTextEntry).toBe(true);
    await Renderer.act(() => tree.unmount());
  },
);

it.each([
  ['Create a vault', 'Sample master password'],
  ['View samples', 'Search samples'],
])('resets the two-minute idle timeout during %s', async (choice, label) => {
  jest.useFakeTimers();
  let tree!: Renderer.ReactTestRenderer;
  await Renderer.act(() => {
    tree = Renderer.create(<App />);
  });
  const advance = async (ms: number) => {
    await Renderer.act(() => {
      jest.advanceTimersByTime(ms);
    });
  };
  const field = () =>
    tree.root.findByProps({ accessibilityLabel: label }).props;
  await pressButton(tree, choice);
  await advance(90_000);
  await Renderer.act(() => {
    field().onChangeText('Temporary input');
  });
  await advance(90_000);
  expect(field().value).toBe('Temporary input');
  await Renderer.act(() => {
    tree.root
      .find(node => typeof node.props.onTouchStart === 'function')
      .props.onTouchStart();
  });
  await advance(119_999);
  expect(field().value).toBe('Temporary input');
  await advance(1);
  expect(JSON.stringify(tree.toJSON())).toContain('Welcome to Elvio');
  await pressButton(tree, choice);
  expect(field().value).toBe('');
  await Renderer.act(() => tree.unmount());
});

it.each([
  ['Create a vault', 'Choose a master password', 'Prepare for recovery'],
  ['Restore a vault', 'Find your encrypted backup', 'Check the restored vault'],
])('walks through %s and resets on back', async (choice, first, last) => {
  let tree!: Renderer.ReactTestRenderer;
  await Renderer.act(() => {
    tree = Renderer.create(<App />);
  });
  const press = (label: string) => pressButton(tree, label);
  const screen = () => JSON.stringify(tree.toJSON());
  const advance = async () => {
    if (choice === 'Create a vault') {
      const field = (label: string) =>
        tree.root.findByProps({ accessibilityLabel: label }).props;
      expect(field('Sample master password').value).toBe('');
      expect(field('Sample master password').secureTextEntry).toBe(true);
      expect(field('Next').disabled).toBe(true);
      await press('Show passwords');
      expect(field('Sample master password').secureTextEntry).toBe(false);
      await Renderer.act(() => {
        field('Sample master password').onChangeText('A sample phrase');
        field('Confirm sample password').onChangeText('A sample phrase ');
      });
      expect(field('Next').disabled).toBe(true);
      await Renderer.act(() => {
        field('Confirm sample password').onChangeText('A sample phrase');
      });
      expect(field('Next').disabled).toBe(false);
    }
    await press('Next');
    expect(screen()).not.toContain('A sample phrase');
  };
  await press(choice);
  expect(screen()).toContain(first);
  await advance();
  expect(screen()).toContain(last);
  await press('Back');
  expect(screen()).toContain(first);
  await advance();
  await press('Return to welcome');
  expect(screen()).toContain('Welcome to Elvio');
  await press(choice);
  await press('Back');
  expect(screen()).toContain('Welcome to Elvio');
  await Renderer.act(() => tree.unmount());
});
