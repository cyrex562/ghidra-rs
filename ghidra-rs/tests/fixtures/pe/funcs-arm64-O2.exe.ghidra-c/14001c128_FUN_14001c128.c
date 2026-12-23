
undefined1  [16] FUN_14001c128(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined1 auVar9 [16];
  
  if (param_1 == 0 && param_2 == 0) {
    return ZEXT816(0);
  }
  uVar3 = (uint)LZCOUNT(param_2);
  if (param_2 == 0) {
    uVar3 = (int)LZCOUNT(param_1) + 0x40;
  }
  uVar2 = uVar3 ^ 0x7f;
  if (uVar2 < 0x71) {
    uVar3 = 0x70 - uVar2;
    uVar8 = param_1 << ((ulonglong)uVar3 & 0x3f);
    bVar5 = (uVar3 & 0x40) == 0;
    uVar7 = uVar8;
    if (bVar5) {
      uVar7 = param_2 << ((ulonglong)uVar3 & 0x3f) |
              (param_1 >> 1) >> ((ulonglong)(uVar2 - 0x71) & 0x3f);
    }
    uVar6 = 0;
    if (bVar5) {
      uVar6 = uVar8;
    }
    uVar7 = uVar7 ^ 0x1000000000000;
  }
  else {
    uVar6 = (param_2 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_2 & 0x5555555555555555) << 1;
    uVar6 = (uVar6 & 0xcccccccccccccccc) >> 2 | (uVar6 & 0x3333333333333333) << 2;
    uVar6 = (uVar6 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar6 = (uVar6 & 0xff00ff00ff00ff00) >> 8 | (uVar6 & 0xff00ff00ff00ff) << 8;
    uVar6 = (uVar6 & 0xffff0000ffff0000) >> 0x10 | (uVar6 & 0xffff0000ffff) << 0x10;
    uVar7 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
    uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
    uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
    uVar1 = (uint)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20);
    if (param_1 == 0) {
      uVar1 = (int)LZCOUNT(uVar6 >> 0x20 | uVar6 << 0x20) + 0x40;
    }
    uVar4 = 0xe - uVar3;
    uVar7 = param_2 >> ((ulonglong)uVar4 & 0x3f);
    bVar5 = (uVar4 & 0x40) == 0;
    uVar6 = uVar7;
    if (bVar5) {
      uVar6 = (param_2 << 1) << ((ulonglong)(uVar3 - 0xf) & 0x3f) |
              param_1 >> ((ulonglong)uVar4 & 0x3f);
    }
    uVar8 = 0;
    if (bVar5) {
      uVar8 = uVar7;
    }
    uVar8 = uVar8 ^ 0x2000000000000;
    if (uVar6 == 0xffffffffffffffff) {
      uVar8 = uVar8 + 1;
    }
    uVar7 = uVar8 >> 1;
    uVar6 = (uVar6 + 1 >> 1 | uVar8 << 0x3f) &
            ((ulonglong)(uVar1 == (uVar4 & 0x7f)) ^ 0xffffffffffffffff);
  }
  auVar9._8_8_ = uVar7 + ((ulonglong)uVar2 << 0x30) + 0x3fff000000000000;
  auVar9._0_8_ = uVar6;
  return auVar9;
}

