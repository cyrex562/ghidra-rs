
ulong128 __fixunssfti(float param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  bool bVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  
  uVar6 = 0;
  if ((int)param_1 < 0) {
    return (ulong128)ZEXT816(0);
  }
  uVar4 = (uint)param_1 >> 0x17 & 0xff;
  uVar7 = 0;
  if (0x7e < uVar4) {
    if (uVar4 != 0xff) {
      uVar1 = (uint)param_1 & 0x7fffff | 0x800000;
      if (uVar4 < 0x96) {
        return (ulong128)ZEXT416(uVar1 >> (ulonglong)(0x16 - ((uint)param_1 >> 0x17) & 0x1f));
      }
      uVar4 = ((uint)param_1 >> 0x17) + 0x6a;
      uVar8 = (ulonglong)uVar1 << ((ulonglong)(uVar4 & 0x7f) & 0x3f);
      bVar5 = (uVar4 & 0x40) == 0;
      uVar2 = uVar8;
      if (bVar5) {
        uVar2 = (ulonglong)((uVar1 >> 1) >> ((ulonglong)~uVar4 & 0x3f));
      }
      uVar3 = 0;
      if (bVar5) {
        uVar3 = uVar8;
      }
      return CONCAT88(uVar2,uVar3);
    }
    uVar6 = 0xffffffffffffffff;
    uVar7 = 0xffffffffffffffff;
  }
  return CONCAT88(uVar7,uVar6);
}

