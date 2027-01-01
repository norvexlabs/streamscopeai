/** Whether `text` is one IP address, version 4 or 6: what the audit's client IP
 *  filter takes. A network (`10.0.0.0/8`), a name or a port is none. */
export function isIpAddress(text: string): boolean {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(text)) return text.split('.').every((n) => String(Number(n)) === n && Number(n) <= 255);
  return text.includes(':') && /^[0-9a-f:.]+$/i.test(text) && URL.canParse(`http://[${text}]/`);
}
