
double __floattidf(ulong128 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  
  uVar8 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar10 = (ulonglong)param_1;
  if (uVar10 == 0 && uVar8 == 0) {
    return 0.0;
  }
  uVar9 = (longlong)uVar8 >> 0x3f;
  uVar7 = (uVar10 ^ uVar9) - uVar9;
  uVar9 = (uVar8 ^ uVar9) - (uVar9 + ((uVar10 ^ uVar9) < uVar9));
  uVar1 = (uint)LZCOUNT(uVar9);
  if (uVar9 == 0) {
    uVar1 = (int)LZCOUNT(uVar7) + 0x40;
  }
  uVar3 = uVar1 ^ 0x7f;
  if (uVar3 < 0x35) {
    uVar10 = uVar7 << ((ulonglong)(0x34 - uVar3) & 0x3f) ^ 0x10000000000000;
  }
  else {
    uVar4 = (uVar8 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar8 & 0x5555555555555555) << 1;
    uVar4 = (uVar4 & 0xcccccccccccccccc) >> 2 | (uVar4 & 0x3333333333333333) << 2;
    uVar4 = (uVar4 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar4 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar4 = (uVar4 & 0xff00ff00ff00ff00) >> 8 | (uVar4 & 0xff00ff00ff00ff) << 8;
    uVar4 = (uVar4 & 0xffff0000ffff0000) >> 0x10 | (uVar4 & 0xffff0000ffff) << 0x10;
    uVar5 = (uVar10 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar10 & 0x5555555555555555) << 1;
    uVar5 = (uVar5 & 0xcccccccccccccccc) >> 2 | (uVar5 & 0x3333333333333333) << 2;
    uVar5 = (uVar5 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar5 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar5 = (uVar5 & 0xff00ff00ff00ff00) >> 8 | (uVar5 & 0xff00ff00ff00ff) << 8;
    uVar5 = (uVar5 & 0xffff0000ffff0000) >> 0x10 | (uVar5 & 0xffff0000ffff) << 0x10;
    uVar2 = (uint)LZCOUNT(uVar5 >> 0x20 | uVar5 << 0x20);
    if (uVar10 == 0) {
      uVar2 = (int)LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20) + 0x40;
    }
    uVar6 = 0x4a - uVar1;
    uVar10 = uVar9 >> ((ulonglong)uVar6 & 0x3f);
    if ((uVar6 & 0x40) == 0) {
      uVar10 = uVar9 * 2 << ((ulonglong)(uVar1 - 0x4b) & 0x3f) | uVar7 >> ((ulonglong)uVar6 & 0x3f);
    }
    uVar10 = (uVar10 ^ 0x20000000000000) + 1 >> 1 &
             ((ulonglong)(uVar2 == (uVar6 & 0x7f)) ^ 0xffffffffffffffff);
  }
  return (double)(uVar10 + ((ulonglong)uVar3 << 0x34) + 0x3ff0000000000000 |
                 uVar8 & 0x8000000000000000);
}

