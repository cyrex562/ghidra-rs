
undefined1  [16] FUN_180022bf8(uint param_1)

{
  uint uVar1;
  ulonglong uVar2;
  uint uVar3;
  undefined1 auVar4 [16];
  
  uVar1 = param_1 & 0x7fffffff;
  uVar2 = (ulonglong)uVar1;
  if (uVar1 - 0x800000 >> 0x18 < 0x7f) {
    uVar1 = (uVar1 >> 0x17) + 0x3f80;
    uVar2 = uVar2 << 0x28 | 0x8000000000000000;
  }
  else if (uVar1 >> 0x17 < 0xff) {
    if (uVar1 == 0) {
      uVar2 = 0;
      uVar1 = 0;
    }
    else {
      uVar3 = (int)LZCOUNT(uVar1) + 0x38U & 0x3f;
      uVar2 = uVar2 << ((ulonglong)(uVar3 + 0x28) & 0x3f) | 0x8000000000000000;
      uVar1 = uVar1 >> (ulonglong)(0x17 - uVar3 & 0x1f) ^ 1 | 0x3f81 - uVar3;
    }
  }
  else {
    uVar2 = uVar2 << 0x28 | 0x8000000000000000;
    uVar1 = 0x7fff;
  }
  uVar3 = 0;
  if (0x7fffffff < param_1) {
    uVar3 = 0xffff8000;
  }
  auVar4._8_8_ = (ulonglong)(uVar1 | uVar3) & 0xffff;
  auVar4._0_8_ = uVar2;
  return auVar4;
}

