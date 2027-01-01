import { describe, expect, it } from 'vitest';
import { isIpAddress } from './ipAddress.js';

describe('isIpAddress', () => {
  it.each(['0.0.0.0', '10.1.2.3', '255.255.255.255', '::1', '2001:db8::1', '2001:DB8:0:0:0:0:0:1', '::ffff:10.1.2.3'])('takes %s', (ip) => {
    expect(isIpAddress(ip)).toBe(true);
  });

  it.each(['', '10.1.2', '10.1.2.256', '10.1.2.3.4', '010.1.2.3', '10.0.0.0/8', '10.1.2.3:80', 'example.com', ':', ':::', '2001:db8::1::2', '[::1]', '::1]/x', 'fe80::1%eth0', ' ::1'])('refuses %j', (text) => {
    expect(isIpAddress(text)).toBe(false);
  });
});
