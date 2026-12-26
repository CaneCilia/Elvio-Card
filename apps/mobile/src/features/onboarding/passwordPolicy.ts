import policy from '../../../../../shared/preview/password-policy.json';

function measure(text: string) {
  let bytes = 0;
  const points = new Set<number>();
  let length = 0;
  for (const character of text) {
    const point = character.codePointAt(0)!;
    if (point >= 0xd800 && point <= 0xdfff) return null;
    bytes += point < 128 ? 1 : point < 2048 ? 2 : point < 65536 ? 3 : 4;
    points.add(point);
    length++;
  }
  return { bytes, length, unique: points.size };
}

export function checkPassword(password: string, confirmation: string) {
  const value = password.normalize('NFC');
  const repeat = confirmation.normalize('NFC');
  const size = measure(value);
  const other = measure(repeat);
  const result = (status: keyof typeof policy.messages) => ({
    status,
    message: policy.messages[status],
    length: size?.length ?? 0,
  });
  if (!size || !other) return result('invalid');
  if (size.bytes > policy.maximumBytes || other.bytes > policy.maximumBytes)
    return result('long');
  if (size.length < policy.minimum) return result('short');
  if (
    size.unique === 1 ||
    /^\s+$/.test(value) ||
    policy.blocked.includes(value.toLowerCase())
  )
    return result('common');
  if (!repeat) return result('confirm');
  return result(value === repeat ? 'match' : 'mismatch');
}
