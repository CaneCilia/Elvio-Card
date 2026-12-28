export type Draft = { title: string; notes: string };

function validText(text: string, limit: number) {
  // Reject unmatched UTF-16 surrogates before conversion to native UTF-8.
  return (
    text.trim().length > 0 &&
    Array.from(text).length <= limit &&
    !/[\uD800-\uDFFF]/u.test(text)
  );
}

export function validNote({ title, notes }: Draft) {
  return validText(title, 128) && validText(notes, 8192);
}

// Keep V1 keys in canonical order. This plaintext must go directly to the writer.
export function encodeNote(draft: Draft): string {
  if (!validNote(draft)) throw new Error('Invalid note');
  return JSON.stringify({
    archived: false,
    attachment_refs: [],
    fields: { category: 'Note', notes: draft.notes },
    payload_schema: 1,
    record_type: 'document',
    title: draft.title.trim(),
  });
}
