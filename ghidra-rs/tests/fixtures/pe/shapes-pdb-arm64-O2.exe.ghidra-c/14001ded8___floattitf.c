
compiler_rt_f128__struct_0_Abi__struct_1 __floattitf(ulong128 param_1)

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
  ulonglong uVar10;
  ulonglong uVar11;
  compiler_rt_f128__struct_0_Abi__struct_1 cVar12;
  
  uVar7 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar6 = (ulonglong)param_1;
  if (uVar6 == 0 && uVar7 == 0) {
    return (compiler_rt_f128__struct_0_Abi__struct_1)ZEXT816(0);
  }
  uVar8 = (longlong)uVar7 >> 0x3f;
  uVar10 = (uVar6 ^ uVar8) - uVar8;
  uVar8 = (uVar7 ^ uVar8) - (uVar8 + ((uVar6 ^ uVar8) < uVar8));
  uVar3 = (uint)LZCOUNT(uVar8);
  if (uVar8 == 0) {
    uVar3 = (int)LZCOUNT(uVar10) + 0x40;
  }
  uVar2 = uVar3 ^ 0x7f;
  if (uVar2 < 0x71) {
    uVar3 = 0x70 - uVar2;
    uVar11 = uVar10 << ((ulonglong)uVar3 & 0x3f);
    bVar5 = (uVar3 & 0x40) == 0;
    uVar9 = uVar11;
    if (bVar5) {
      uVar9 = uVar8 << ((ulonglong)uVar3 & 0x3f) |
              (uVar10 >> 1) >> ((ulonglong)(uVar2 - 0x71) & 0x3f);
    }
    uVar6 = 0;
    if (bVar5) {
      uVar6 = uVar11;
    }
    uVar9 = uVar9 ^ 0x1000000000000;
  }
  else {
    uVar9 = (uVar7 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar7 & 0x5555555555555555) << 1;
    uVar9 = (uVar9 & 0xcccccccccccccccc) >> 2 | (uVar9 & 0x3333333333333333) << 2;
    uVar9 = (uVar9 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar9 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar9 = (uVar9 & 0xff00ff00ff00ff00) >> 8 | (uVar9 & 0xff00ff00ff00ff) << 8;
    uVar9 = (uVar9 & 0xffff0000ffff0000) >> 0x10 | (uVar9 & 0xffff0000ffff) << 0x10;
    uVar11 = (uVar6 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar6 & 0x5555555555555555) << 1;
    uVar11 = (uVar11 & 0xcccccccccccccccc) >> 2 | (uVar11 & 0x3333333333333333) << 2;
    uVar11 = (uVar11 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar11 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar11 = (uVar11 & 0xff00ff00ff00ff00) >> 8 | (uVar11 & 0xff00ff00ff00ff) << 8;
    uVar11 = (uVar11 & 0xffff0000ffff0000) >> 0x10 | (uVar11 & 0xffff0000ffff) << 0x10;
    uVar1 = (uint)LZCOUNT(uVar11 >> 0x20 | uVar11 << 0x20);
    if (uVar6 == 0) {
      uVar1 = (int)LZCOUNT(uVar9 >> 0x20 | uVar9 << 0x20) + 0x40;
    }
    uVar4 = 0xe - uVar3;
    uVar9 = uVar8 >> ((ulonglong)uVar4 & 0x3f);
    bVar5 = (uVar4 & 0x40) == 0;
    uVar6 = uVar9;
    if (bVar5) {
      uVar6 = uVar8 * 2 << ((ulonglong)(uVar3 - 0xf) & 0x3f) | uVar10 >> ((ulonglong)uVar4 & 0x3f);
    }
    uVar10 = 0;
    if (bVar5) {
      uVar10 = uVar9;
    }
    uVar10 = uVar10 ^ 0x2000000000000;
    if (uVar6 == 0xffffffffffffffff) {
      uVar10 = uVar10 + 1;
    }
    uVar9 = uVar10 >> 1;
    uVar6 = (uVar6 + 1 >> 1 | uVar10 << 0x3f) &
            ((ulonglong)(uVar1 == (uVar4 & 0x7f)) ^ 0xffffffffffffffff);
  }
  cVar12.hi = uVar9 + ((ulonglong)uVar2 << 0x30) + 0x3fff000000000000 | uVar7 & 0x8000000000000000;
  cVar12.lo = uVar6;
  return cVar12;
}

