
undefined1  [16] FUN_14001f574(ulonglong param_1)

{
  ulonglong uVar1;
  bool bVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  uint uVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  
  uVar3 = 0;
  if ((longlong)param_1 < 0) {
    return ZEXT816(0);
  }
  uVar8 = (uint)(param_1 >> 0x20);
  uVar7 = uVar8 >> 0x14 & 0x7ff;
  uVar4 = 0;
  if (0x3fe < uVar7) {
    if (0xffffff7f < uVar7 - 0x47f) {
      uVar5 = param_1 & 0xfffffffffffff | 0x10000000000000;
      uVar8 = uVar8 >> 0x14;
      if (uVar7 < 0x433) {
        auVar10._0_8_ = uVar5 >> ((ulonglong)(0x33 - uVar8) & 0x3f);
        auVar10._8_8_ = 0;
        return auVar10;
      }
      uVar8 = uVar8 + 0x4d;
      uVar6 = uVar5 << ((ulonglong)(uVar8 & 0x7f) & 0x3f);
      bVar2 = (uVar8 & 0x40) == 0;
      uVar1 = uVar6;
      if (bVar2) {
        uVar1 = (uVar5 >> 1) >> ((ulonglong)~uVar8 & 0x3f);
      }
      uVar5 = 0;
      if (bVar2) {
        uVar5 = uVar6;
      }
      auVar11._8_8_ = uVar1;
      auVar11._0_8_ = uVar5;
      return auVar11;
    }
    uVar3 = 0xffffffffffffffff;
    uVar4 = 0xffffffffffffffff;
  }
  auVar9._8_8_ = uVar4;
  auVar9._0_8_ = uVar3;
  return auVar9;
}

