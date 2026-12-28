import { encodeNote } from '../documents/notePayload';

export const kinds = {
  document: 'Note',
  credential: 'Login',
  identity: 'Identity card',
  payment_reference: 'Payment reference',
};
export type Kind = keyof typeof kinds;
export type Row = { type: Kind; title: string; id: string; revision: string };
export type Values = Record<string, string>;
export const fields: Record<Kind, string[]> = {
  document: ['title', 'notes'],
  credential: ['service', 'username', 'password'],
  identity: [
    'document_type',
    'issuer',
    'holder',
    'identifier_last4',
    'issued_on',
    'expires_on',
  ],
  payment_reference: [
    'issuer',
    'nickname',
    'last4',
    'expiry_month',
    'expiry_year',
  ],
};
export const labels: Values = {
  title: 'Title',
  notes: 'Note',
  service: 'Service',
  username: 'Username',
  password: 'Password',
  document_type: 'Document type',
  issuer: 'Issuer',
  holder: 'Holder',
  identifier_last4: 'Last four digits (optional)',
  issued_on: 'Issued on (optional, YYYY-MM-DD)',
  expires_on: 'Expires on (optional, YYYY-MM-DD)',
  nickname: 'Nickname (optional)',
  last4: 'Last four digits',
  expiry_month: 'Expiry month (1–12)',
  expiry_year: 'Expiry year (2000–2199)',
};

export function search(rows: Row[], query: string) {
  const term = query.trim().normalize('NFC').toLowerCase();
  return rows.filter(row =>
    row.title.normalize('NFC').toLowerCase().includes(term),
  );
}

function requireField(ok: boolean, message: string) {
  if (!ok) throw new Error(message);
}

export function encode(type: Kind, values: Values) {
  const data: Record<string, string | number> = {};
  let title = '';
  for (const key of Object.keys(values))
    requireField(fields[type].includes(key), 'Unsupported field.');
  for (const key of fields[type]) {
    const raw = values[key] ?? '';
    const value = ['password', 'notes'].includes(key) ? raw : raw.trim();
    if (
      !value &&
      ['nickname', 'identifier_last4', 'issued_on', 'expires_on'].includes(key)
    )
      continue;
    const limit =
      key === 'password'
        ? 4096
        : key === 'username'
        ? 320
        : key === 'notes'
        ? 8192
        : 128;
    requireField(
      !!value.trim() &&
        Array.from(value).length <= limit &&
        !/[\uD800-\uDFFF]/u.test(value),
      'Check ' + labels[key] + '.',
    );
    if (key.endsWith('last4'))
      requireField(/^[0-9]{4}$/.test(raw), 'Use exactly four digits.');
    if (key.endsWith('_on')) {
      requireField(
        /^\d{4}-\d{2}-\d{2}$/.test(value) &&
          !value.startsWith('0000') &&
          Number.isFinite(Date.parse(value)) &&
          new Date(value).toISOString().startsWith(value),
        'Enter a valid calendar date.',
      );
    }
    if (key === 'expiry_month' || key === 'expiry_year') {
      requireField(
        (key === 'expiry_month' ? /^(0?[1-9]|1[0-2])$/ : /^(20|21)\d{2}$/).test(
          value,
        ),
        'Check the expiry date.',
      );
      data[key] = Number(value);
    } else data[key] = value;
  }
  if (type === 'document')
    return encodeNote({ title: values.title, notes: values.notes });
  if (type === 'credential') title = String(data.service);
  if (type === 'identity') {
    title = String(data.document_type);
    requireField(
      !data.issued_on || !data.expires_on || data.issued_on <= data.expires_on,
      'Expiry must follow issue date.',
    );
  }
  if (type === 'payment_reference') {
    title = String(data.nickname || data.issuer);
    requireField(
      !/\p{N}/u.test(String(data.issuer) + (data.nickname || '')),
      'Remove numbers from issuer and nickname.',
    );
  }
  const sorted: Record<string, string | number> = {};
  Object.keys(data)
    .sort()
    .forEach(k => {
      sorted[k] = data[k];
    });
  return JSON.stringify({
    archived: false,
    attachment_refs: [],
    fields: sorted,
    payload_schema: 1,
    record_type: type,
    title,
  });
}
