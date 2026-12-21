import records from '../../../../../shared/preview/records.json';

export const categories = [
  'All',
  ...new Set(records.map(item => item.category)),
];

export function visibleRecords(category: string, query: string) {
  const term = query.trim().toLowerCase();
  return records.filter(
    item =>
      (category === 'All' || item.category === category) &&
      [item.title, item.subtitle, item.category].some(value =>
        value.toLowerCase().includes(term),
      ),
  );
}
