
undefined1  [16] FUN_18001e858(uint param_1)

{
  uint uVar1;
  ulonglong uVar2;
  uint uVar3;
  undefined1 auVar4 [16];
  
  if (param_1 == 0) {
    return ZEXT816(0);
  }
  uVar1 = -param_1;
  if (-1 < (int)param_1) {
    uVar1 = param_1;
  }
  uVar3 = (uint)LZCOUNT(uVar1) ^ 0x1f;
  uVar2 = 0x8000000000000000;
  if (-1 < (int)param_1) {
    uVar2 = 0;
  }
  auVar4._8_8_ = 0;
  auVar4._0_8_ = ((ulonglong)uVar1 << ((ulonglong)(0x34 - uVar3) & 0x3f) ^ 0x10000000000000) +
                 ((ulonglong)uVar3 << 0x34) + 0x3ff0000000000000 | uVar2;
  return auVar4;
}

