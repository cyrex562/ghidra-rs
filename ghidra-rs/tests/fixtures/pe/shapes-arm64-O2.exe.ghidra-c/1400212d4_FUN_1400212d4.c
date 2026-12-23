
undefined1  [16] FUN_1400212d4(ulonglong param_1,uint param_2)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  bool bVar6;
  ulonglong uVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  
  uVar2 = param_2 & 0x7fff;
  if (uVar2 < 0x3fff) {
    return ZEXT816(0);
  }
  if (0x407d < uVar2) {
    uVar5 = (longlong)((ulonglong)(uint)(int)(short)param_2 << 0x20) >> 0x2f;
    auVar8._8_8_ = uVar5 ^ 0x7fffffffffffffff;
    auVar8._0_8_ = ~uVar5;
    return auVar8;
  }
  uVar1 = uVar2 + 0x42;
  uVar7 = param_1 << ((ulonglong)(uVar1 & 0x7f) & 0x3f);
  uVar5 = 0;
  if ((0x3e - uVar2 & 0x40) == 0) {
    uVar5 = param_1 >> ((ulonglong)(0x3e - uVar2 & 0x7f) & 0x3f);
  }
  bVar6 = (uVar1 & 0x40) == 0;
  uVar4 = uVar7;
  if (bVar6) {
    uVar4 = (param_1 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
  }
  uVar3 = 0;
  if (bVar6) {
    uVar3 = uVar7;
  }
  if (0x403d < uVar2) {
    uVar5 = uVar3;
  }
  uVar7 = 0;
  if (0x403d < uVar2) {
    uVar7 = uVar4;
  }
  uVar4 = uVar5;
  if (0x7fffffff < (uint)(int)(short)param_2) {
    uVar4 = -uVar5;
    uVar7 = -(uVar7 + (uVar5 != 0));
  }
  auVar9._8_8_ = uVar7;
  auVar9._0_8_ = uVar4;
  return auVar9;
}

