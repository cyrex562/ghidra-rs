
undefined1  [16] FUN_1400225d0(uint param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  bool bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined1 auVar8 [16];
  
  uVar2 = param_1 & 0x7fff;
  uVar7 = (ulonglong)uVar2;
  if ((uVar2 - 0x400 >> 0xb & 0x1f) < 0xf) {
    uVar6 = 0;
    uVar7 = (uVar7 << 0x26) + 0x3ff0000000000000;
  }
  else if (uVar2 >> 10 < 0x1f) {
    if (uVar2 == 0) {
      uVar6 = 0;
      uVar7 = 0;
    }
    else {
      uVar3 = (int)LZCOUNT(uVar2 << 0x10) + 0x1bU & 0x1f;
      uVar1 = uVar3 + 0x66;
      bVar5 = (uVar1 & 0x40) == 0;
      uVar7 = uVar7 << ((ulonglong)uVar1 & 0x3f);
      uVar4 = uVar7;
      if (bVar5) {
        uVar4 = (ulonglong)((uVar2 >> 1) >> ((ulonglong)~uVar1 & 0x3f));
      }
      uVar6 = 0;
      if (bVar5) {
        uVar6 = uVar7;
      }
      uVar7 = uVar4 ^ 0x1000000000000 | (ulonglong)(0x3ff1 - uVar3) << 0x30;
    }
  }
  else {
    uVar6 = 0;
    uVar7 = uVar7 << 0x26 | 0x7fff000000000000;
  }
  auVar8._8_8_ = uVar7 | (ulonglong)(param_1 & 0x8000) << 0x30;
  auVar8._0_8_ = uVar6;
  return auVar8;
}

