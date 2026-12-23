
undefined1  [16] FUN_1800203f0(uint param_1)

{
  uint uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  uint uVar5;
  bool bVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  ulonglong uVar9;
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  
  uVar7 = 0;
  if ((param_1 >> 0xf & 1) != 0) {
    return ZEXT816(0);
  }
  uVar8 = 0;
  uVar4 = (param_1 & 0xfc00) >> 10 & 0x1f;
  if (0xe < uVar4) {
    if (uVar4 != 0x1f) {
      uVar5 = param_1 >> 10 & 0x3f;
      uVar1 = param_1 & 0x3ff | 0x400;
      if (uVar4 < 0x19) {
        return ZEXT416(uVar1 >> (ulonglong)(9 - uVar5 & 0xf));
      }
      uVar5 = uVar5 + 0x67;
      uVar9 = (ulonglong)uVar1 << ((ulonglong)(uVar5 & 0x7f) & 0x3f);
      bVar6 = (uVar5 & 0x40) == 0;
      uVar2 = uVar9;
      if (bVar6) {
        uVar2 = (ulonglong)((uVar1 >> 1) >> ((ulonglong)~uVar5 & 0x3f));
      }
      uVar3 = 0;
      if (bVar6) {
        uVar3 = uVar9;
      }
      auVar11._8_8_ = uVar2;
      auVar11._0_8_ = uVar3;
      return auVar11;
    }
    uVar7 = 0xffffffffffffffff;
    uVar8 = 0xffffffffffffffff;
  }
  auVar10._8_8_ = uVar8;
  auVar10._0_8_ = uVar7;
  return auVar10;
}

