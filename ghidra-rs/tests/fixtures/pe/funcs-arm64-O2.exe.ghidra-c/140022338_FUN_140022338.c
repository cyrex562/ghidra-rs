
undefined1  [16] FUN_140022338(ulonglong param_1)

{
  ulonglong uVar1;
  uint uVar2;
  ulonglong uVar3;
  uint uVar4;
  undefined1 auVar5 [16];
  
  uVar3 = param_1 & 0x7fffffffffffffff;
  if (uVar3 + 0xfff0000000000000 >> 0x35 < 0x3ff) {
    uVar2 = (uint)(uVar3 >> 0x34) + 0x3c00;
    uVar1 = param_1 << 0xb | 0x8000000000000000;
  }
  else if (uVar3 >> 0x34 < 0x7ff) {
    if (uVar3 == 0) {
      uVar1 = 0;
      uVar2 = 0;
    }
    else {
      uVar2 = (int)LZCOUNT(uVar3) + 0x75U & 0x7f;
      uVar1 = uVar3 << ((ulonglong)(uVar2 + 0xb) & 0x3f) | 0x8000000000000000;
      uVar2 = (uint)(uVar3 >> ((ulonglong)(0x34 - uVar2) & 0x3f)) ^ 1 | 0x3c01 - uVar2;
    }
  }
  else {
    uVar1 = param_1 << 0xb | 0x8000000000000000;
    uVar2 = 0x7fff;
  }
  uVar4 = 0;
  if (0x7fffffffffffffff < param_1) {
    uVar4 = 0xffff8000;
  }
  auVar5._8_8_ = (ulonglong)(uVar2 | uVar4) & 0xffff;
  auVar5._0_8_ = uVar1;
  return auVar5;
}

