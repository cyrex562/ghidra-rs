
void srand48(c_long seedval)

{
                    /* Unresolved local var: u32 xi@[???] */
  c_stdlib_drand48_lcg_1 = 5;
  DAT_000a5394 = seedval << 0x10 | 0x330e;
  c_stdlib_drand48_lcg_0 = 0;
  DAT_000a4e24 = 0xdeece66d;
  DAT_000a4e2c = 0xb;
  c_stdlib_drand48_lcg_2 = 0;
  return;
}

