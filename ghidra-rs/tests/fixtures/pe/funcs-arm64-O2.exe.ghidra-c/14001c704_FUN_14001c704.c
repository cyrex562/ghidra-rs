
undefined1  [16] FUN_14001c704(ulonglong param_1,ulonglong param_2)

{
  ulonglong uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  undefined1 auVar9 [16];
  
  if (param_1 == 0 && param_2 == 0) {
    return ZEXT816(0);
  }
  uVar6 = (uint)LZCOUNT(param_2);
  if (param_2 == 0) {
    uVar6 = (int)LZCOUNT(param_1) + 0x40;
  }
  uVar3 = uVar6 ^ 0x7f;
  if (uVar3 < 0x40) {
    uVar6 = uVar6 ^ 0x40;
    uVar8 = param_1 << ((ulonglong)uVar6 & 0x3f);
    bVar5 = (uVar6 & 0x40) == 0;
    uVar7 = 0;
    if (bVar5) {
      uVar7 = uVar8;
    }
    if (bVar5) {
      uVar8 = param_2 << ((ulonglong)uVar6 & 0x3f) | (param_1 >> 1) >> ((ulonglong)uVar3 & 0x3f);
    }
    uVar6 = (uint)uVar8;
  }
  else {
    uVar7 = (param_2 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_2 & 0x5555555555555555) << 1;
    uVar7 = (uVar7 & 0xcccccccccccccccc) >> 2 | (uVar7 & 0x3333333333333333) << 2;
    uVar7 = (uVar7 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar7 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar7 = (uVar7 & 0xff00ff00ff00ff00) >> 8 | (uVar7 & 0xff00ff00ff00ff) << 8;
    uVar7 = (uVar7 & 0xffff0000ffff0000) >> 0x10 | (uVar7 & 0xffff0000ffff) << 0x10;
    uVar8 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar8 = (uVar8 & 0xcccccccccccccccc) >> 2 | (uVar8 & 0x3333333333333333) << 2;
    uVar8 = (uVar8 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar8 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar8 = (uVar8 & 0xff00ff00ff00ff00) >> 8 | (uVar8 & 0xff00ff00ff00ff) << 8;
    uVar8 = (uVar8 & 0xffff0000ffff0000) >> 0x10 | (uVar8 & 0xffff0000ffff) << 0x10;
    uVar4 = uVar6 ^ 0x3f;
    uVar2 = (uint)LZCOUNT(uVar8 >> 0x20 | uVar8 << 0x20);
    if (param_1 == 0) {
      uVar2 = (int)LZCOUNT(uVar7 >> 0x20 | uVar7 << 0x20) + 0x40;
    }
    uVar8 = param_2 >> ((ulonglong)uVar4 & 0x3f);
    bVar5 = (uVar4 & 0x40) == 0;
    uVar7 = uVar8;
    if (bVar5) {
      uVar7 = (param_2 << 1) << ((ulonglong)uVar6 & 0x3f) | param_1 >> ((ulonglong)uVar4 & 0x3f);
    }
    uVar1 = 0;
    if (bVar5) {
      uVar1 = uVar8;
    }
    if (uVar7 == 0xffffffffffffffff) {
      uVar1 = uVar1 + 1;
    }
    uVar6 = (uint)(uVar1 >> 1) & 0x7fff;
    uVar7 = (uVar7 + 1 >> 1 | uVar1 << 0x3f) &
            ((ulonglong)(uVar2 == (uVar4 & 0x7f)) ^ 0xffffffffffffffff);
  }
  auVar9._0_8_ = uVar7 | 0x8000000000000000;
  auVar9._8_8_ = (ulonglong)(uVar3 + 0x3fff + uVar6) & 0xffff;
  return auVar9;
}

