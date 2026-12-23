/**
 * 把后端返回的 ISO 时间或日期格式化为浏览器本地展示文案。
 *
 * 日期型字段（如 `installed_at` 的 `YYYY-MM-DD`）按原值展示，避免被当作
 * UTC 午夜后在本地时区偏移到前一天；其余时间统一按浏览器时区与本地习惯格式化。
 *
 * @param value 后端时间值
 * @param fallback 无法解析时的回退文案
 * @returns 本地化时间或回退文案
 */
export function formatBrowserDateTime(
  value: string | number | Date | null | undefined,
  fallback = '—',
): string {
  if (value === null || value === undefined || value === '') return fallback;
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value.trim())) {
    return value.trim();
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return fallback;
  try {
    const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
    return new Intl.DateTimeFormat(undefined, {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
      ...(timeZone ? { timeZone } : {}),
    }).format(date);
  } catch {
    return date.toLocaleString();
  }
}
