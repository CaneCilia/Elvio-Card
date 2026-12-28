import { encodeNote } from '../src/features/documents/notePayload';

it('counts Unicode code points and preserves body whitespace and escapes', () => {
  const title = '😀'.repeat(128);
  const notes = ' \n"\\' + '😀'.repeat(8188);
  expect(JSON.parse(encodeNote({ title, notes }))).toMatchObject({
    title,
    fields: { notes },
  });
  expect(() => encodeNote({ title: title + 'a', notes })).toThrow(
    'Invalid note',
  );
  expect(() => encodeNote({ title, notes: notes + 'a' })).toThrow(
    'Invalid note',
  );
});

it.each(['', ' \t\n', 'bad\ud800', '\udfff'])(
  'rejects invalid text in either field',
  value => {
    expect(() => encodeNote({ title: value, notes: 'Body' })).toThrow(
      'Invalid note',
    );
    expect(() => encodeNote({ title: 'Title', notes: value })).toThrow(
      'Invalid note',
    );
  },
);
