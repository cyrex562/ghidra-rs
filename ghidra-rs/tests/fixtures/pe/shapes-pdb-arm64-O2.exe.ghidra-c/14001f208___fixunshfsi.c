
uint __fixunshfsi(float2 param_1)

{
  ushort uVar1;
  uint uVar2;
  
  uVar2 = 0;
  if ((-1 < (short)param_1) && (uVar1 = (ushort)param_1 >> 10 & 0x1f, 0xe < uVar1)) {
    if (uVar1 != 0x1f) {
      uVar2 = (ushort)param_1 & 0x3ff | 0x400;
      if (uVar1 < 0x19) {
        return uVar2 >> (ulonglong)(9 - ((ushort)param_1 >> 10) & 0xf);
      }
      return uVar2 << (ulonglong)(((ushort)param_1 >> 10) + 7 & 0x1f);
    }
    uVar2 = 0xffffffff;
  }
  return uVar2;
}

