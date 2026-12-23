
float2 __floorh(float2 param_1)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  
  uVar3 = (ushort)param_1 >> 10 & 0x1f;
  if (uVar3 < 0x19) {
    uVar2 = (uint)(short)param_1;
    if (uVar3 < 0xf) {
      if (-1 < (int)uVar2) {
        return FLOAT_UNKNOWN;
      }
      if ((float)param_1 == 0.0) {
        return param_1;
      }
      return FLOAT_UNKNOWN;
    }
    uVar1 = -1 << (ulonglong)(9 - ((ushort)param_1 >> 10) & 0xf);
    if ((uVar2 & (uVar1 ^ 0xffffffff)) != 0) {
      uVar3 = (ushort)uVar1;
      return (float2)((~uVar3 & (ushort)(uVar2 >> 0xf)) + (short)param_1 & uVar3);
    }
  }
  return param_1;
}

