
undefined1  [16] FUN_18001dcc8(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined1 auVar10 [16];
  
  if (param_1 == 0 && param_2 == 0) {
    return ZEXT816(0);
  }
  uVar6 = (longlong)param_2 >> 0x3f;
  uVar8 = (param_1 ^ uVar6) - uVar6;
  uVar6 = (param_2 ^ uVar6) - (uVar6 + ((param_1 ^ uVar6) < uVar6));
  uVar3 = (uint)LZCOUNT(uVar6);
  if (uVar6 == 0) {
    uVar3 = (int)LZCOUNT(uVar8) + 0x40;
  }
  uVar2 = uVar3 ^ 0x7f;
  if (uVar2 < 0x71) {
    uVar3 = 0x70 - uVar2;
    uVar9 = uVar8 << ((ulonglong)uVar3 & 0x3f);
    bVar5 = (uVar3 & 0x40) == 0;
    uVar7 = uVar9;
    if (bVar5) {
      uVar7 = uVar6 << ((ulonglong)uVar3 & 0x3f) |
              (uVar8 >> 1) >> ((ulonglong)(uVar2 - 0x71) & 0x3f);
    }
    uVar8 = 0;
    if (bVar5) {
      uVar8 = uVar9;
    }
    uVar7 = uVar7 ^ 0x1000000000000;
  }
  else {
    uVar9 = (param_2 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_2 & 0x5555555555555555) << 1;
    uVar9 = (uVar9 & 0xcccccccccccccccc) >> 2 | (uVar9 & 0x3333333333333333) << 2;
    uVar9 = (uVar9 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar9 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar9 = (uVar9 & 0xff00ff00ff00ff00) >> 8 | (uVar9 & 0xff00ff00ff00ff) << 8;
    uVar9 = (uVar9 & 0xffff0000ffff0000) >> 0x10 | (uVar9 & 0xffff0000ffff) << 0x10;
    uVar7 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
    uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
    uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
    uVar1 = (uint)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20);
    if (param_1 == 0) {
      uVar1 = (int)LZCOUNT(uVar9 >> 0x20 | uVar9 << 0x20) + 0x40;
    }
    uVar4 = 0xe - uVar3;
    uVar7 = uVar6 >> ((ulonglong)uVar4 & 0x3f);
    bVar5 = (uVar4 & 0x40) == 0;
    uVar9 = uVar7;
    if (bVar5) {
      uVar9 = uVar6 * 2 << ((ulonglong)(uVar3 - 0xf) & 0x3f) | uVar8 >> ((ulonglong)uVar4 & 0x3f);
    }
    uVar8 = 0;
    if (bVar5) {
      uVar8 = uVar7;
    }
    uVar8 = uVar8 ^ 0x2000000000000;
    if (uVar9 == 0xffffffffffffffff) {
      uVar8 = uVar8 + 1;
    }
    uVar7 = uVar8 >> 1;
    uVar8 = (uVar9 + 1 >> 1 | uVar8 << 0x3f) &
            ((ulonglong)(uVar1 == (uVar4 & 0x7f)) ^ 0xffffffffffffffff);
  }
  auVar10._8_8_ =
       uVar7 + ((ulonglong)uVar2 << 0x30) + 0x3fff000000000000 | param_2 & 0x8000000000000000;
  auVar10._0_8_ = uVar8;
  return auVar10;
}

