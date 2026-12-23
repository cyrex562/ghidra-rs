
undefined1  [16] FUN_180022ca8(uint param_1)

{
  uint uVar1;
  undefined1 auVar2 [16];
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar1 = param_1 & 0x7fffffff;
  uVar3 = (ulonglong)uVar1;
  if (uVar1 - 0x800000 >> 0x18 < 0x7f) {
    uVar4 = uVar3 * 0x20000000 + 0x3800000000000000;
  }
  else if (uVar1 >> 0x17 < 0xff) {
    uVar4 = 0;
    if (uVar1 != 0) {
      uVar4 = uVar3 << ((ulonglong)((int)LZCOUNT(uVar1) + 0x15) & 0x3f) ^ 0x10000000000000 |
              (ulonglong)(0x381 - ((int)LZCOUNT(uVar1) + 0x38U & 0x3f)) << 0x34;
    }
  }
  else {
    uVar4 = uVar3 << 0x1d | 0x7ff0000000000000;
  }
  auVar2._4_4_ = (uint)(uVar4 >> 0x20) | param_1 & 0x80000000;
  auVar2._0_4_ = (int)uVar4;
  auVar2._8_8_ = 0;
  return auVar2;
}

