
undefined1  [16] FUN_140020244(uint param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  bool bVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  
  uVar6 = 0;
  if ((int)param_1 < 0) {
    return ZEXT816(0);
  }
  uVar4 = param_1 >> 0x17 & 0xff;
  uVar7 = 0;
  if (0x7e < uVar4) {
    if (uVar4 != 0xff) {
      uVar1 = param_1 & 0x7fffff | 0x800000;
      if (uVar4 < 0x96) {
        return ZEXT416(uVar1 >> (ulonglong)(0x16 - (param_1 >> 0x17) & 0x1f));
      }
      uVar4 = (param_1 >> 0x17) + 0x6a;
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
      auVar10._8_8_ = uVar2;
      auVar10._0_8_ = uVar3;
      return auVar10;
    }
    uVar6 = 0xffffffffffffffff;
    uVar7 = 0xffffffffffffffff;
  }
  auVar9._8_8_ = uVar7;
  auVar9._0_8_ = uVar6;
  return auVar9;
}

