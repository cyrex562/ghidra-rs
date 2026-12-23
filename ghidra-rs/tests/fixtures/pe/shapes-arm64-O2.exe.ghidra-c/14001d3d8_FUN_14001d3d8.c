
undefined1  [16] FUN_14001d3d8(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  uint uVar5;
  undefined1 auVar6 [16];
  ulonglong uVar7;
  
  if (param_1 == 0 && param_2 == 0) {
    return ZEXT816(0);
  }
  uVar1 = (uint)LZCOUNT(param_2);
  if (param_2 == 0) {
    uVar1 = (int)LZCOUNT(param_1) + 0x40;
  }
  uVar3 = uVar1 ^ 0x7f;
  if (uVar3 < 0x35) {
    uVar7 = param_1 << ((ulonglong)(0x34 - uVar3) & 0x3f) ^ 0x10000000000000;
  }
  else {
    uVar7 = (param_2 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_2 & 0x5555555555555555) << 1;
    uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
    uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
    uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
    uVar4 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar4 = (uVar4 & 0xcccccccccccccccc) >> 2 | (uVar4 & 0x3333333333333333) << 2;
    uVar4 = (uVar4 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar4 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar4 = (uVar4 & 0xff00ff00ff00ff00) >> 8 | (uVar4 & 0xff00ff00ff00ff) << 8;
    uVar4 = (uVar4 & 0xffff0000ffff0000) >> 0x10 | (uVar4 & 0xffff0000ffff) << 0x10;
    uVar2 = (uint)LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20);
    if (param_1 == 0) {
      uVar2 = (int)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20) + 0x40;
    }
    uVar5 = 0x4a - uVar1;
    uVar7 = param_2 >> ((ulonglong)uVar5 & 0x3f);
    if ((uVar5 & 0x40) == 0) {
      uVar7 = (param_2 << 1) << ((ulonglong)(uVar1 - 0x4b) & 0x3f) |
              param_1 >> ((ulonglong)uVar5 & 0x3f);
    }
    uVar7 = (uVar7 ^ 0x20000000000000) + 1 >> 1 &
            ((ulonglong)(uVar2 == (uVar5 & 0x7f)) ^ 0xffffffffffffffff);
  }
  auVar6._8_8_ = 0;
  auVar6._0_8_ = uVar7 + ((ulonglong)uVar3 << 0x34) + 0x3ff0000000000000;
  return auVar6;
}

