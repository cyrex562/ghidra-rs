
undefined1  [16] FUN_140022728(uint param_1)

{
  uint uVar1;
  undefined1 auVar2 [16];
  ulonglong uVar3;
  
  uVar1 = param_1 & 0x7fff;
  uVar3 = (ulonglong)uVar1;
  if ((uVar1 - 0x400 >> 0xb & 0x1f) < 0xf) {
    uVar3 = (uVar3 << 0x2a) + 0x3f00000000000000;
  }
  else if (uVar1 >> 10 < 0x1f) {
    if (uVar1 == 0) {
      uVar3 = 0;
    }
    else {
      uVar1 = (int)LZCOUNT(uVar1 << 0x10) + 0x1bU & 0x1f;
      uVar3 = uVar3 << ((ulonglong)(uVar1 + 0x2a) & 0x3f) ^ 0x10000000000000 |
              (ulonglong)(0x3f1 - uVar1) << 0x34;
    }
  }
  else {
    uVar3 = uVar3 << 0x2a | 0x7ff0000000000000;
  }
  auVar2._4_4_ = (uint)(uVar3 >> 0x20) | (uint)(((ulonglong)(param_1 & 0x8000) << 0x30) >> 0x20);
  auVar2._0_4_ = (int)uVar3;
  auVar2._8_8_ = 0;
  return auVar2;
}

