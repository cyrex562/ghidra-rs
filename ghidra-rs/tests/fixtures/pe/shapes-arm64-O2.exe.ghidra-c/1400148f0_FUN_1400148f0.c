
float FUN_1400148f0(float param_1)

{
  uint uVar1;
  
  uVar1 = (uint)param_1 >> 0x17 & 0xff;
  if (uVar1 < 0x96) {
    if (uVar1 < 0x7f) {
      if (-1 < (int)param_1) {
        return 0.0;
      }
      if (param_1 == 0.0) {
        return param_1;
      }
      return -1.0;
    }
    uVar1 = -1 << (ulonglong)(0x16 - ((uint)param_1 >> 0x17) & 0x1f);
    if (((uint)param_1 & (uVar1 ^ 0xffffffff)) != 0) {
      return (float)((~uVar1 & (int)param_1 >> 0x1f) + (int)param_1 & uVar1);
    }
  }
  return param_1;
}

