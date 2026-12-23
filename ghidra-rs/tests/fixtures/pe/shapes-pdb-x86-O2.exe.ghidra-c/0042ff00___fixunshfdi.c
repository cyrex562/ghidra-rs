
ulong64 __cdecl __fixunshfdi(float2 param_1)

{
  undefined4 uVar1;
  uint uVar2;
  uint uVar3;
  byte bVar4;
  undefined4 uVar5;
  uint uVar6;
  ushort uVar7;
  
  uVar7 = (ushort)param_1 >> 10 & 0x1f;
  uVar1 = 0;
  if (uVar7 < 0xf || (short)param_1 < 0) {
    uVar5 = 0;
  }
  else {
    uVar1 = 0xffffffff;
    uVar5 = 0xffffffff;
    if (uVar7 != 0x1f) {
      uVar6 = (ushort)param_1 & 0x3ff | 0x400;
      bVar4 = (byte)((ushort)param_1 >> 10);
      if (uVar7 < 0x19) {
        return (ulong64)(uVar6 >> (9 - bVar4 & 0xf));
      }
      bVar4 = bVar4 + 0x27;
      uVar2 = uVar6 << (bVar4 & 0x1f);
      uVar3 = uVar2;
      uVar6 = 0 << (bVar4 & 0x1f) | uVar6 >> 0x20 - (bVar4 & 0x1f);
      if ((bVar4 & 0x20) != 0) {
        uVar3 = 0;
        uVar6 = uVar2;
      }
      return CONCAT44(uVar6,uVar3);
    }
  }
  return CONCAT44(uVar5,uVar1);
}

