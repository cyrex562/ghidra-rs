
undefined1  [16] FUN_140022bfc(ulonglong param_1)

{
  uint uVar1;
  ulonglong uVar2;
  bool bVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  undefined1 auVar7 [16];
  
  uVar5 = param_1 & 0x7fffffffffffffff;
  if (uVar5 + 0xfff0000000000000 >> 0x35 < 0x3ff) {
    uVar4 = param_1 << 0x3c;
    uVar5 = (uVar5 >> 4) + 0x3c00000000000000;
  }
  else if (uVar5 >> 0x34 < 0x7ff) {
    if (uVar5 == 0) {
      uVar4 = 0;
      uVar5 = 0;
    }
    else {
      uVar1 = (int)LZCOUNT(uVar5) + 0x31;
      bVar3 = (uVar1 & 0x40) == 0;
      uVar6 = uVar5 << ((ulonglong)uVar1 & 0x3f);
      uVar2 = uVar6;
      if (bVar3) {
        uVar2 = (uVar5 >> 1) >> ((ulonglong)~uVar1 & 0x3f);
      }
      uVar4 = 0;
      if (bVar3) {
        uVar4 = uVar6;
      }
      uVar5 = uVar2 ^ 0x1000000000000 |
              (ulonglong)(0x3c01 - ((int)LZCOUNT(uVar5) + 0x75U & 0x7f)) << 0x30;
    }
  }
  else {
    uVar4 = param_1 << 0x3c;
    uVar5 = uVar5 >> 4 | 0x7fff000000000000;
  }
  auVar7._8_8_ = uVar5 | param_1 & 0x8000000000000000;
  auVar7._0_8_ = uVar4;
  return auVar7;
}

