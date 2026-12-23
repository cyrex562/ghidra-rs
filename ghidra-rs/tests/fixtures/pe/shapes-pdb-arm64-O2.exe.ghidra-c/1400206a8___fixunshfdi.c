
ulong64 __fixunshfdi(float2 param_1)

{
  uint uVar1;
  ushort uVar2;
  ulong64 uVar3;
  
  uVar3 = 0;
  if ((-1 < (short)param_1) && (uVar2 = (ushort)param_1 >> 10 & 0x1f, 0xe < uVar2)) {
    if (uVar2 != 0x1f) {
      uVar1 = (ushort)param_1 & 0x3ff | 0x400;
      if (uVar2 < 0x19) {
        return (ulonglong)(uVar1 >> (ulonglong)(9 - ((ushort)param_1 >> 10) & 0xf));
      }
      return (ulonglong)uVar1 << ((ulonglong)(((ushort)param_1 >> 10) + 0x27) & 0x3f);
    }
    uVar3 = 0xffffffffffffffff;
  }
  return uVar3;
}

