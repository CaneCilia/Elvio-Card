import { VaultSession } from '../src/core/security/VaultSession';
import React from 'react';
import { Button, Switch, TextInput } from 'react-native';
import Renderer from 'react-test-renderer';
import NoteEditor from '../src/features/documents/NoteEditor';

it('requires a fresh check after either edit and discards drafts on lock', async () => {
  const save = jest
    .fn()
    .mockRejectedValueOnce(new Error('private'))
    .mockResolvedValue(undefined);
  const native = {
    saveNote: save,
    lock: jest.fn().mockResolvedValue(undefined),
  };
  let session = new VaultSession(native, 'one');
  const editor = (key: string | null) => (
    <NoteEditor editorKey={key} onActivity={jest.fn()} session={session} />
  );
  let tree!: Renderer.ReactTestRenderer;
  await Renderer.act(() => {
    tree = Renderer.create(editor('first'));
  });
  const edit = (index: number, value: string) =>
    Renderer.act(() => {
      tree.root.findAllByType(TextInput)[index].props.onChangeText(value);
    });
  const check = () =>
    Renderer.act(() => {
      tree.root.findByType(Switch).props.onValueChange(true);
    });
  const button = () => tree.root.findByType(Button).props;
  await check();
  expect(button().disabled).toBe(true);
  await edit(0, '😀'.repeat(129));
  await check();
  expect(button().disabled).toBe(true);
  await edit(0, ' Example ');
  expect(button().disabled).toBe(true);
  await check();
  expect(button().disabled).toBe(true);
  await edit(1, 'Fictional');
  expect(button().disabled).toBe(true);
  await check();
  expect(button().disabled).toBe(false);
  await Renderer.act(async () => {
    await button().onPress();
  });
  expect(save).toHaveBeenCalledWith(
    'one',
    JSON.stringify(require('../tests/security/note.json')),
  );
  expect(JSON.stringify(tree.toJSON())).not.toContain('private');
  expect(button().disabled).toBe(true);
  await check();
  await Renderer.act(async () => {
    await session.lock();
  });
  expect(tree.toJSON()).toBeNull();
  await Renderer.act(() => {
    session = new VaultSession(native, 'two');
    tree.update(editor('first'));
  });
  expect(
    tree.root.findAllByType(TextInput).map(input => input.props.value),
  ).toEqual(['', '']);
  expect(tree.root.findByType(Switch).props.value).toBe(false);
  await edit(0, 'New');
  await edit(1, 'New body');
  await check();
  await Renderer.act(async () => {
    await button().onPress();
  });
  expect(save).toHaveBeenLastCalledWith('two', expect.any(String));
  expect(tree.root.findAllByType(TextInput)).toHaveLength(0);
  await Renderer.act(() => {
    tree.unmount();
  });
});
