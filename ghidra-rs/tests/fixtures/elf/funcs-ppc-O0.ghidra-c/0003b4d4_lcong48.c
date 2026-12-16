
void lcong48(c_ushort (*param) [7])

{
  DAT_000a3a94 = CONCAT22((*param)[1],(*param)[0]);
  c_stdlib_drand48_lcg_0 = (uint)(*param)[2];
  c_stdlib_drand48_lcg_1 = (uint)(*param)[5];
  DAT_000a34fc = CONCAT22((*param)[4],(*param)[3]);
  c_stdlib_drand48_lcg_2 = 0;
  DAT_000a3504 = (uint)(*param)[6];
  return;
}

