
c_ushort (*) [3] seed48(c_ushort (*seed16v) [3])

{
                    /* Unresolved local var: u48 xi@[???] */
  c_stdlib_drand48_seed48_xi = (short)DAT_000a4014;
  DAT_000a400a = (short)((uint)DAT_000a4014 >> 0x10);
  DAT_000a400c = c_stdlib_drand48_lcg_0._2_2_;
  c_stdlib_drand48_lcg_1 = 5;
  DAT_000a3a9c = 0xdeece66d;
  DAT_000a4014 = CONCAT22((*seed16v)[1],(*seed16v)[0]);
  DAT_000a3aa4 = 0xb;
  c_stdlib_drand48_lcg_0 = (uint)(*seed16v)[2];
  c_stdlib_drand48_lcg_2 = 0;
  return (c_ushort (*) [3])&c_stdlib_drand48_seed48_xi;
}

