
ulong128 __fixunshfti(float2 param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ushort uVar5;
  bool bVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  ulonglong uVar9;
  
  uVar7 = 0;
  if ((short)param_1 < 0) {
    return (ulong128)ZEXT816(0);
  }
  uVar8 = 0;
  uVar5 = (ushort)param_1 >> 10 & 0x1f;
  if (0xe < uVar5) {
    if (uVar5 != 0x1f) {
      uVar2 = (ushort)param_1 & 0x3ff | 0x400;
      if (uVar5 < 0x19) {
        return (ulong128)ZEXT416(uVar2 >> (ulonglong)(9 - ((ushort)param_1 >> 10) & 0xf));
      }
      uVar1 = ((ushort)param_1 >> 10) + 0x67;
      uVar9 = (ulonglong)uVar2 << ((ulonglong)(uVar1 & 0x7f) & 0x3f);
      bVar6 = (uVar1 & 0x40) == 0;
      uVar3 = uVar9;
      if (bVar6) {
        uVar3 = (ulonglong)((uVar2 >> 1) >> ((ulonglong)~uVar1 & 0x3f));
      }
      uVar4 = 0;
      if (bVar6) {
        uVar4 = uVar9;
      }
      return CONCAT88(uVar3,uVar4);
    }
    uVar7 = 0xffffffffffffffff;
    uVar8 = 0xffffffffffffffff;
  }
  return CONCAT88(uVar8,uVar7);
}

