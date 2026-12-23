
/* WARNING: Unknown calling convention */

f128 __subtf3(f128 a,f128 b)

{
  f128 fVar1;
  undefined1 local_20 [16];
  
  local_20[0xf] = SUB161((undefined1  [16])b >> 0x78,0);
  local_20._0_15_ = SUB1615(b,0);
  local_20[0xf] = local_20[0xf] ^ 0x80;
  fVar1 = add_f128(a,(f128)local_20);
  return fVar1;
}

