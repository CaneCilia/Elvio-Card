import React from 'react';
import { Switch, TextInput } from 'react-native';
import Renderer from 'react-test-renderer';
import LocalVault from '../src/features/vault/LocalVault';
import { encode, search, type Row } from '../src/features/vault/records';

const payment = {
  issuer: 'Bank',
  nickname: 'Café',
  last4: '0001',
  expiry_month: '02',
  expiry_year: '2030',
};
it('maps all four editors to V1 and searches normalized titles only', () => {
  const wire = encode('payment_reference', payment);
  expect(JSON.parse(wire)).toMatchObject({
    title: 'Café',
    fields: { last4: '0001', expiry_month: 2, expiry_year: 2030 },
  });
  expect(
    encode('credential', {
      username: 'user',
      service: 'Service',
      password: 'demo',
    }),
  ).toContain('"title":"Service"');
  expect(
    encode('identity', {
      document_type: 'Badge',
      holder: 'Demo',
      issuer: 'Office',
      issued_on: '2024-02-29',
    }),
  ).toContain('"title":"Badge"');
  expect(encode('document', { title: 'Example', notes: 'Fictional' })).toBe(
    JSON.stringify(require('../tests/security/note.json')),
  );
  const rows: Row[] = [
    {
      id: 'Private',
      revision: '0001',
      title: 'Café',
      type: 'payment_reference',
    },
  ];
  expect(search(rows, ' CAFE\u0301 ')).toEqual(rows);
  for (const term of ['Private', '0001', 'payment_reference', 'Bank'])
    expect(search(rows, term)).toHaveLength(0);
});
it.each<Record<string, string>>([
  { last4: '00010' },
  { last4: '１２３４' },
  { issuer: 'Bank 123' },
  { cvv: '123' },
  { pin: '1234' },
  { otp: '123456' },
  { pan: '4111111111111111' },
  { attachment_refs: 'demo' },
  { expiry_month: '13' },
  { expiry_year: '2200' },
])('blocks invalid payment fields %p', invalid => {
  expect(() =>
    encode('payment_reference', { ...payment, ...invalid }),
  ).toThrow();
});
it('rejects invalid and reversed identity dates', () => {
  const badge = { issuer: 'Office', holder: 'Demo', document_type: 'Badge' };
  expect(() =>
    encode('identity', { ...badge, issued_on: '2023-02-29' }),
  ).toThrow();
  expect(() =>
    encode('identity', {
      ...badge,
      issued_on: '2024-12-01',
      expires_on: '2024-01-01',
    }),
  ).toThrow();
});

it('runs create, edit and confirmed deletion through the session bridge', async () => {
  const password = 'Fictional test phrase!';
  let saved: { title: string } | undefined;
  const request = jest.fn(async (input: string) => {
    const req = JSON.parse(input);
    if (req.op === 'create') return JSON.stringify('session');
    expect(req.token).toBe('session');
    if (req.id) expect(req.password).toBe(password);
    if (req.op === 'list')
      return JSON.stringify(
        saved
          ? [
              {
                title: saved.title,
                type: 'document',
                id: 'id',
                revision: 'revision',
              },
            ]
          : [],
      );
    if (req.op === 'save') saved = JSON.parse(req.payload);
    if (req.op === 'read') return JSON.stringify(saved);
    if (req.op === 'delete') saved = undefined;
    return 'null';
  });
  const bridge = { request, lock: jest.fn() };
  let tree!: Renderer.ReactTestRenderer;
  await Renderer.act(() => {
    tree = Renderer.create(
      <LocalVault bridge={bridge} close={jest.fn()} activity={jest.fn()} />,
    );
  });
  const press = async (label: string) =>
    Renderer.act(async () => {
      const control = tree.root.findAll(
        b =>
          b.props.accessibilityLabel === label &&
          typeof b.props.onPress === 'function',
      )[0];
      expect(control.props.disabled).toBeFalsy();
      await control.props.onPress();
    });
  const type = (label: string, v: string) =>
    Renderer.act(() => {
      tree.root
        .findAllByType(TextInput)
        .find(t => t.props.accessibilityLabel === label)!
        .props.onChangeText(v);
    });
  const check = () =>
    Renderer.act(() => {
      tree.root.findByType(Switch).props.onValueChange(true);
    });
  await press('Set up test vault');
  await type('Vault password', password);
  await type('Repeat vault password', password);
  await press('Create local vault');
  await press('+ Note');
  await type('Title', 'Example');
  await check();
  await type('Note', 'Private');
  expect(tree.root.findByType(Switch).props.value).toBe(false);
  await check();
  await press('Save record');
  expect(JSON.stringify(tree.toJSON())).not.toContain('Private');
  await press('Note · Example');
  await type('Vault password', password);
  await press('Open record');
  await type('Title', 'Changed');
  await check();
  await type('Vault password', password);
  await press('Save record');
  await press('Note · Changed');
  await type('Vault password', password);
  await press('Open record');
  await press('Delete record');
  await type('Vault password', password);
  await press('Confirm deletion');
  expect(saved).toBeUndefined();
  await Renderer.act(() => {
    tree.unmount();
  });
  expect(bridge.lock).toHaveBeenCalled();
});
