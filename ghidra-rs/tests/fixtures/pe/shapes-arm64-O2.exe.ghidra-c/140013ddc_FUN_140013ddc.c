
uint FUN_140013ddc(uint param_1)

{
  uint uVar1;
  uint uVar2;
  
  uVar2 = (param_1 & 0xfc00) >> 10 & 0x1f;
  if (uVar2 < 0x19) {
    uVar1 = (uint)(short)(float2)param_1;
    if (uVar2 < 0xf) {
      if (-1 < (int)uVar1) {
        return 0;
      }
      if ((float)(float2)param_1 == 0.0) {
        return param_1;
      }
      return 0xbc00;
    }
    uVar2 = -1 << (ulonglong)(9 - (param_1 >> 10 & 0x3f) & 0xf);
    if ((uVar1 & (uVar2 ^ 0xffffffff)) != 0) {
      return (~uVar2 & uVar1 >> 0xf) + uVar1 & uVar2;
    }
  }
  return param_1;
}

