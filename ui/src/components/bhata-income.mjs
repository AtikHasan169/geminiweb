// Income display helpers for the Saved Families bhata profile.
// Saved 0 is a real income value; missing/invalid stays null so the
// profile shows — instead of inventing 0.
export function incomeValue(value) {
  if (typeof value === 'number') {
    return Number.isFinite(value) && value >= 0 ? value : null;
  }
  if (typeof value !== 'string') return null;
  const normalized = value
    .replace(/[০-৯]/g, (d) => '০১২৩৪৫৬৭৮৯'.indexOf(d))
    .replace(/,/g, '')
    .trim();
  if (!/^\d+(\.\d+)?$/.test(normalized)) return null;
  const parsed = Number(normalized);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
}

export function formatIncome(value) {
  const income = incomeValue(value);
  return income === null ? '—' : income.toLocaleString('en-US');
}

function digits(value) {
  return String(value ?? '')
    .replace(/[০-৯]/g, (d) => '০১২৩৪৫৬৭৮৯'.indexOf(d))
    .replace(/\D+/g, '');
}

function personId(person) {
  return digits(person?.nid_or_brn || person?.nid || person?.brn_id
    || person?.brn || person?.national_id || '');
}

function personDob(person) {
  return String(person?.dob || person?.date_of_birth || '').trim();
}

function isSelfRow(person) {
  return person?.is_self === true || person?.is_self === 1
    || person?.is_self === '1'
    || String(person?.relationship_id ?? '') === '260';
}

// Head is displayed once as the first member row. Some saved records
// also carry that same person inside family_members (self flag,
// relationship 260, or same ID+DOB); exclude that duplicate from both
// the table rows and the household total.
export function householdIncome(head, members) {
  const safeHead = head && typeof head === 'object' ? head : {};
  const safeMembers = Array.isArray(members)
    ? members.filter((m) => m && typeof m === 'object') : [];
  const headId = personId(safeHead);
  const headDob = personDob(safeHead);
  const uniqueMembers = safeMembers.filter((member) => {
    if (isSelfRow(member)) return false;
    const memberId = personId(member);
    if (!headId || !memberId || memberId !== headId) return true;
    const memberDob = personDob(member);
    return Boolean(headDob && memberDob && headDob !== memberDob);
  });
  const rows = [safeHead, ...uniqueMembers];
  const incomes = rows.map((row) => incomeValue(row.estimate_annual_income));
  const total = incomes.some((income) => income === null)
    ? null
    : incomes.reduce((sum, income) => sum + income, 0);
  return { members: uniqueMembers, incomes, total };
}
