
ulonglong FUN_140036630(void)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  undefined1 in_XMM0 [16];
  
  uVar2 = in_XMM0._0_4_ & 0x7fffffff;
  if (uVar2 - 0x800000 < 0x7f000000) {
    uVar4 = (ulonglong)uVar2 * 0x20000000;
    uVar3 = uVar4 + 0x3800000000000000;
  }
  else {
    if (uVar2 < 0x7f800000) {
      if (uVar2 == 0) {
        uVar3 = 0;
        uVar4 = 0xff800000;
        goto LAB_1400366ac;
      }
      uVar1 = 0x1f;
      if (uVar2 != 0) {
        for (; uVar2 >> uVar1 == 0; uVar1 = uVar1 - 1) {
        }
      }
      uVar4 = (ulonglong)uVar2 << ((char)(uVar1 ^ 0x1f) + 0x15U & 0x3f) ^ 0x10000000000000;
      uVar3 = (ulonglong)(0x381 - ((uVar1 ^ 0x1f) + 0x38 & 0x3f)) << 0x34;
    }
    else {
      uVar4 = (ulonglong)uVar2 << 0x1d;
      uVar3 = 0x7ff0000000000000;
    }
    uVar3 = uVar3 | uVar4;
  }
LAB_1400366ac:
  uVar2 = movmskps((int)uVar4,in_XMM0);
  return (ulonglong)uVar2 << 0x3f | uVar3;
}

