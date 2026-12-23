
uint FUN_14001e6e4(ulonglong param_1,ulonglong param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  uint uVar10;
  
  if (param_1 == 0 && param_2 == 0) {
    return 0;
  }
  uVar9 = (longlong)param_2 >> 0x3f;
  uVar8 = (param_1 ^ uVar9) - uVar9;
  uVar9 = (param_2 ^ uVar9) - (uVar9 + ((param_1 ^ uVar9) < uVar9));
  uVar1 = (uint)((longlong)param_2 >> 0x3f) & 0xffff8000;
  uVar2 = (uint)LZCOUNT(uVar9);
  if (uVar9 == 0) {
    uVar2 = (int)LZCOUNT(uVar8) + 0x40;
  }
  uVar10 = uVar2 ^ 0x7f;
  if (uVar10 < 0xb) {
    uVar10 = (int)uVar8 << (ulonglong)(10 - uVar10 & 0xf) ^ 0x400;
  }
  else {
    uVar5 = (param_2 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_2 & 0x5555555555555555) << 1;
    uVar5 = (uVar5 & 0xcccccccccccccccc) >> 2 | (uVar5 & 0x3333333333333333) << 2;
    uVar5 = (uVar5 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar5 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar5 = (uVar5 & 0xff00ff00ff00ff00) >> 8 | (uVar5 & 0xff00ff00ff00ff) << 8;
    uVar5 = (uVar5 & 0xffff0000ffff0000) >> 0x10 | (uVar5 & 0xffff0000ffff) << 0x10;
    uVar6 = (param_1 & 0xaaaaaaaaaaaaaaaa) >> 1 | (param_1 & 0x5555555555555555) << 1;
    uVar6 = (uVar6 & 0xcccccccccccccccc) >> 2 | (uVar6 & 0x3333333333333333) << 2;
    uVar6 = (uVar6 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar6 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar6 = (uVar6 & 0xff00ff00ff00ff00) >> 8 | (uVar6 & 0xff00ff00ff00ff) << 8;
    uVar6 = (uVar6 & 0xffff0000ffff0000) >> 0x10 | (uVar6 & 0xffff0000ffff) << 0x10;
    uVar7 = 0x74 - uVar2;
    uVar3 = (uint)LZCOUNT(uVar6 >> 0x20 | uVar6 << 0x20);
    if (param_1 == 0) {
      uVar3 = (int)LZCOUNT(uVar5 >> 0x20 | uVar5 << 0x20) + 0x40;
    }
    uVar4 = (uint)(uVar9 >> ((ulonglong)uVar7 & 0x3f));
    if ((uVar7 & 0x40) == 0) {
      uVar4 = (uint)(uVar9 * 2 << ((ulonglong)(uVar2 - 0x75) & 0x3f)) |
              (uint)(uVar8 >> ((ulonglong)uVar7 & 0x3f));
    }
    if (0xf < uVar10) {
      return uVar1 | 0x7c00;
    }
    uVar10 = (uVar4 ^ 0x800) + 1 >> 1 & 0x7fff & (uVar3 == (uVar7 & 0x7f) ^ 0xffffffff);
  }
  return uVar10 + (-0x72 - uVar2) * 0x400 | uVar1;
}

