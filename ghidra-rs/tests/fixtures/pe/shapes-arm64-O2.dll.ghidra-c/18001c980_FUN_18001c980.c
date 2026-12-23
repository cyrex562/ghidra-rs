
undefined1  [16] FUN_18001c980(ulonglong param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  uint uVar3;
  bool bVar4;
  ulonglong uVar5;
  undefined1 auVar6 [16];
  
  if (param_1 == 0) {
    return ZEXT816(0);
  }
  uVar3 = (uint)LZCOUNT(param_1) ^ 0x3f;
  uVar5 = param_1 << ((ulonglong)(0x70 - uVar3) & 0x3f);
  bVar4 = (0x70 - uVar3 & 0x40) == 0;
  uVar1 = uVar5;
  if (bVar4) {
    uVar1 = (param_1 >> 1) >> ((ulonglong)(uVar3 - 0x71) & 0x3f);
  }
  uVar2 = 0;
  if (bVar4) {
    uVar2 = uVar5;
  }
  auVar6._8_8_ = (uVar1 ^ 0x1000000000000) + ((ulonglong)uVar3 << 0x30) + 0x3fff000000000000;
  auVar6._0_8_ = uVar2;
  return auVar6;
}

