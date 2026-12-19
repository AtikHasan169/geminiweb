export function incomeValue(value: unknown): number | null;
export function formatIncome(value: unknown): string;
export function householdIncome<T extends Record<string, unknown>>(
  head: T,
  members: T[],
): { members: T[]; incomes: (number | null)[]; total: number | null };
