
undefined1  [16] FUN_1400201cc(ulonglong param_1,ulonglong param_2)

{
  ushort uVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  
  uVar1 = (ushort)(param_2 >> 0x30);
  uVar4 = uVar1 & 0x7fff;
  if (uVar4 < 0x3fff) {
    return ZEXT816(0);
  }
  if (uVar4 - 0x407e < 0xffffff81) {
    auVar9._8_8_ = (longlong)param_2 >> 0x3f ^ 0x7fffffffffffffff;
    auVar9._0_8_ = ~((longlong)param_2 >> 0x3f);
    return auVar9;
  }
  uVar2 = param_2 & 0xffffffffffff | 0x1000000000000;
  uVar7 = (uint)uVar1;
  if (uVar4 < 0x406f) {
    uVar5 = (ulonglong)(0x6f - uVar7 & 0x7f);
    uVar8 = uVar2 >> (uVar5 & 0x3f);
    uVar6 = uVar8;
    uVar3 = 0;
    if ((0x6f - uVar7 & 0x40) == 0) {
      uVar6 = (uVar2 << 1) << ((ulonglong)(uVar7 - 0x70) & 0x3f) | param_1 >> (uVar5 & 0x3f);
      uVar3 = uVar8;
    }
  }
  else {
    uVar7 = uVar7 + 0x11;
    uVar5 = param_1 << ((ulonglong)(uVar7 & 0x7f) & 0x3f);
    uVar3 = uVar5;
    uVar6 = 0;
    if ((uVar7 & 0x40) == 0) {
      uVar3 = uVar2 << ((ulonglong)(uVar7 & 0x7f) & 0x3f) |
              (param_1 >> 1) >> ((ulonglong)~uVar7 & 0x3f);
      uVar6 = uVar5;
    }
  }
  if (0x7fffffffffffffff < param_2) {
    uVar3 = -(uVar3 + (uVar6 != 0));
    uVar6 = -uVar6;
  }
  auVar10._8_8_ = uVar3;
  auVar10._0_8_ = uVar6;
  return auVar10;
}

