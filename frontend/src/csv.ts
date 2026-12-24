export function csvCell(value: unknown): string {
  let text = String(value ?? '')
  if (
    typeof value === 'string' &&
    (/^[\t\r\n]/.test(value) || /^[\s]*[=+\-@]/.test(value))
  ) {
    text = `'${text}`
  }
  return `"${text.replaceAll('"', '""')}"`
}
