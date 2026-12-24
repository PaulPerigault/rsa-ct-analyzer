// The findings table of README.md. A test compares the two.
export const checks = [
  {
    check: 'Modulus below 1024 bits / below --min-bits (default 2048)',
    id: 'key-size',
    severity: 'critical / high',
  },
  {
    check: 'Public exponent invalid (e < 3 or even) / 3 / below 65537',
    id: 'public-exponent',
    severity: 'critical / medium / low',
  },
  { check: 'Divisible by a prime below 2¹⁶', id: 'small-factor', severity: 'critical' },
  { check: 'Perfect square (n = p²)', id: 'perfect-square', severity: 'critical' },
  { check: 'Modulus is prime', id: 'prime-modulus', severity: 'critical' },
  { check: "Close primes, factored by Fermat's method", id: 'close-primes', severity: 'critical' },
  { check: 'Prime shared with another key (batch GCD)', id: 'shared-prime', severity: 'critical' },
  { check: 'Same key in several inputs', id: 'duplicate-key', severity: 'high' },
  { check: 'Certificate signed with MD2/MD4/MD5/SHA-1', id: 'weak-signature', severity: 'medium' },
  { check: 'Certificate expired', id: 'expired', severity: 'low' },
  { check: 'Private key given as input', id: 'private-key-material', severity: 'medium' },
];
