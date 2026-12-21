import { checkPassword } from '../src/features/onboarding/passwordPolicy';

const demo = 'A sample phrase';
const boundary = demo + 'x' + '\u{1F512}'.repeat(252);
it.each([
  [demo, demo, 'match'],
  [demo.slice(0, 14), '', 'short'],
  [demo, demo.toLowerCase(), 'mismatch'],
  [demo, demo + ' ', 'mismatch'],
  [demo, '', 'confirm'],
  ['PASSWORDPASSWORD', '', 'common'],
  ['a'.repeat(15), '', 'common'],
  [demo + 'e\u0301', demo + '\u00e9', 'match'],
  [demo + '\ud800', '', 'invalid'],
  [demo, '\udfff', 'invalid'],
  [demo.slice(0, 13) + '\u{1F512}', '', 'short'],
  [boundary, boundary, 'match'],
  [boundary + 'x', '', 'long'],
])('checks synthetic case %#', (value, confirmation, expected) => {
  expect(checkPassword(value, confirmation).status).toBe(expected);
});
