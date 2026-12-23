
undefined1  [16] FUN_180022de0(uint param_1)

{
  uint uVar1;
  uint uVar2;
  ulonglong uVar3;
  undefined1 auVar4 [16];
  
  uVar2 = param_1 & 0x7fff;
  uVar3 = (ulonglong)uVar2;
  if ((uVar2 - 0x400 >> 0xb & 0x1f) < 0xf) {
    uVar2 = (uVar2 >> 10) + 0x3ff0;
    uVar3 = uVar3 << 0x35 | 0x8000000000000000;
  }
  else if (uVar2 >> 10 < 0x1f) {
    if (uVar2 == 0) {
      uVar3 = 0;
      uVar2 = 0;
    }
    else {
      uVar1 = (int)LZCOUNT(uVar2 << 0x10) + 0x1bU & 0x1f;
      uVar3 = uVar3 << ((ulonglong)(uVar1 + 0x35) & 0x3f) | 0x8000000000000000;
      uVar2 = uVar2 >> (ulonglong)(10 - uVar1 & 0x1f) ^ 1 | 0x3ff1 - uVar1;
    }
  }
  else {
    uVar3 = uVar3 << 0x35 | 0x8000000000000000;
    uVar2 = 0x7fff;
  }
  auVar4._8_4_ = uVar2 | param_1 & 0x8000;
  auVar4._0_8_ = uVar3;
  auVar4._12_4_ = 0;
  return auVar4;
}

