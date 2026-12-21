import React from 'react';
import { AppState } from 'react-native';
import Renderer from 'react-test-renderer';
import App from '../src/app/App';
import { visibleRecords } from '../src/features/dashboard/preview';

jest.mock('react-native-safe-area-context', () => {
  const { View } = require('react-native');
  return { SafeAreaProvider: View, SafeAreaView: View };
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
  const press = async (label: string) => {
    const button = tree.root.find(
      node =>
        typeof node.props.onPress === 'function' &&
        node.props.accessibilityLabel?.startsWith(label),
    );
    await Renderer.act(() => {
      button.props.onPress();
    });
  };
  expect(screen()).toContain('Wallet preview');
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
  expect(screen()).toContain('Wallet preview');
  expect(screen()).not.toContain('Personal email');
  await Renderer.act(() => tree.unmount());
  listener.mockRestore();
});
