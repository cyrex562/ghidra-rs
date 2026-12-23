
undefined1  [16] FUN_18001f900(ulonglong param_1,uint param_2)

{
  uint uVar1;
  ulonglong uVar2;
  bool bVar3;
  undefined8 uVar4;
  ulonglong uVar5;
  undefined8 uVar6;
  ulonglong uVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  
  uVar6 = 0;
  if ((param_2 >> 0xf & 1) != 0) {
    return ZEXT816(0);
  }
  uVar1 = param_2 & 0x7fff;
  uVar4 = 0;
  if (0x3ffe < uVar1) {
    if (uVar1 < 0x407f) {
      if (uVar1 < 0x403e) {
        uVar5 = 0;
        uVar7 = param_1 >> ((ulonglong)(0x3e - uVar1 & 0x7f) & 0x3f);
        bVar3 = (0x3e - uVar1 & 0x40) == 0;
      }
      else {
        uVar1 = uVar1 + 0x42;
        uVar7 = param_1 << ((ulonglong)(uVar1 & 0x7f) & 0x3f);
        bVar3 = (uVar1 & 0x40) == 0;
        uVar5 = uVar7;
        if (bVar3) {
          uVar5 = (param_1 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
        }
      }
      uVar2 = 0;
      if (bVar3) {
        uVar2 = uVar7;
      }
      auVar9._8_8_ = uVar5;
      auVar9._0_8_ = uVar2;
      return auVar9;
    }
    uVar6 = 0xffffffffffffffff;
    uVar4 = 0xffffffffffffffff;
  }
  auVar8._8_8_ = uVar4;
  auVar8._0_8_ = uVar6;
  return auVar8;
}

