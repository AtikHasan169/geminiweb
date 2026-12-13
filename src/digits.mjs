// Bangla digits (০-৯) → English digits (0-9) for NID/BRN inputs.
// Mixed Bangla/English input normalizes digit-by-digit; every other
// character (separators included) is left untouched so each caller
// keeps its existing separator/validation handling.
const BANGLA_DIGITS = '০১২৩৪৫৬৭৮৯';

export function normalizeBanglaDigits(value) {
  return String(value ?? '').replace(/[০-৯]/g, (ch) => String(BANGLA_DIGITS.indexOf(ch)));
}
