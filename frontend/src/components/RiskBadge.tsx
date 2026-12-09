import type { RiskLabel } from '../types';

export function RiskBadge({ label }: { label: RiskLabel | string }) {
  const normalized = label.toLowerCase();
  const cls =
    normalized === 'fraudulent'
      ? 'badge badge-fraudulent'
      : normalized === 'suspicious'
        ? 'badge badge-suspicious'
        : 'badge badge-genuine';

  return <span className={cls}>{normalized}</span>;
}
