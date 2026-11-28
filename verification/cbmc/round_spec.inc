static uint64_t rotl(uint64_t x, int n) { return n ? (x << n) | (x >> (64 - n)) : x; }
/* FIPS 202 Sec. 3.2.2 rho offsets, state index i = x + 5y. */
static const int RHO[25] = {0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14};
/* FIPS 202 Sec. 3.3: Rnd = iota(chi(pi(rho(theta(A))))). */
static void spec_round(uint64_t A[25], int r) {
  uint64_t C[5], D[5], B[25];
  for (int x = 0; x < 5; x++) C[x] = A[x] ^ A[x+5] ^ A[x+10] ^ A[x+15] ^ A[x+20];
  for (int x = 0; x < 5; x++) D[x] = C[(x+4)%5] ^ rotl(C[(x+1)%5], 1);
  for (int i = 0; i < 25; i++) A[i] ^= D[i%5];
  for (int x = 0; x < 5; x++) for (int y = 0; y < 5; y++)
    B[y + 5*((2*x + 3*y) % 5)] = rotl(A[x + 5*y], RHO[x + 5*y]);
  for (int x = 0; x < 5; x++) for (int y = 0; y < 5; y++)
    A[x + 5*y] = B[x + 5*y] ^ ((~B[(x+1)%5 + 5*y]) & B[(x+2)%5 + 5*y]);
  A[0] ^= RC[r];
}
int main(void) {
  uint64_t a[25], b[25]; int r = nondet_int();
  __CPROVER_assume(r >= 0 && r < 24);
  for (int i = 0; i < 25; i++) { a[i] = nondet_u64(); b[i] = a[i]; }
  my_round(a, r); spec_round(b, r);
  for (int i = 0; i < 25; i++) assert(a[i] == b[i]);
  return 0;
}
