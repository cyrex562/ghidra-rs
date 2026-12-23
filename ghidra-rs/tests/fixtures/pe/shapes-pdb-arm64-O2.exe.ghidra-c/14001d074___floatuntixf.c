
compiler_rt_f80__struct_2_Abi __floatuntixf(ulong128 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  bool bVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  compiler_rt_f80__struct_2_Abi cVar10;
  
  uVar6 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar5 = (ulonglong)param_1;
  if (uVar5 == 0 && uVar6 == 0) {
    return (compiler_rt_f80__struct_2_Abi)ZEXT816(0);
  }
  uVar7 = (uint)LZCOUNT(uVar6);
  if (uVar6 == 0) {
    uVar7 = (int)LZCOUNT(uVar5) + 0x40;
  }
  uVar2 = uVar7 ^ 0x7f;
  if (uVar2 < 0x40) {
    uVar7 = uVar7 ^ 0x40;
    uVar9 = uVar5 << ((ulonglong)uVar7 & 0x3f);
    bVar4 = (uVar7 & 0x40) == 0;
    uVar8 = 0;
    if (bVar4) {
      uVar8 = uVar9;
    }
    if (bVar4) {
      uVar9 = uVar6 << ((ulonglong)uVar7 & 0x3f) | (uVar5 >> 1) >> ((ulonglong)uVar2 & 0x3f);
    }
    uVar7 = (uint)uVar9;
  }
  else {
    uVar8 = (uVar6 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar6 & 0x5555555555555555) << 1;
    uVar8 = (uVar8 & 0xcccccccccccccccc) >> 2 | (uVar8 & 0x3333333333333333) << 2;
    uVar8 = (uVar8 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar8 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar8 = (uVar8 & 0xff00ff00ff00ff00) >> 8 | (uVar8 & 0xff00ff00ff00ff) << 8;
    uVar8 = (uVar8 & 0xffff0000ffff0000) >> 0x10 | (uVar8 & 0xffff0000ffff) << 0x10;
    uVar9 = (uVar5 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar5 & 0x5555555555555555) << 1;
    uVar9 = (uVar9 & 0xcccccccccccccccc) >> 2 | (uVar9 & 0x3333333333333333) << 2;
    uVar9 = (uVar9 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar9 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar9 = (uVar9 & 0xff00ff00ff00ff00) >> 8 | (uVar9 & 0xff00ff00ff00ff) << 8;
    uVar9 = (uVar9 & 0xffff0000ffff0000) >> 0x10 | (uVar9 & 0xffff0000ffff) << 0x10;
    uVar3 = uVar7 ^ 0x3f;
    uVar1 = (uint)LZCOUNT(uVar9 >> 0x20 | uVar9 << 0x20);
    if (uVar5 == 0) {
      uVar1 = (int)LZCOUNT(uVar8 >> 0x20 | uVar8 << 0x20) + 0x40;
    }
    uVar9 = uVar6 >> ((ulonglong)uVar3 & 0x3f);
    bVar4 = (uVar3 & 0x40) == 0;
    uVar8 = uVar9;
    if (bVar4) {
      uVar8 = (uVar6 << 1) << ((ulonglong)uVar7 & 0x3f) | uVar5 >> ((ulonglong)uVar3 & 0x3f);
    }
    uVar5 = 0;
    if (bVar4) {
      uVar5 = uVar9;
    }
    if (uVar8 == 0xffffffffffffffff) {
      uVar5 = uVar5 + 1;
    }
    uVar7 = (uint)(uVar5 >> 1) & 0x7fff;
    uVar8 = (uVar8 + 1 >> 1 | uVar5 << 0x3f) &
            ((ulonglong)(uVar1 == (uVar3 & 0x7f)) ^ 0xffffffffffffffff);
  }
  cVar10.mantissa = uVar8 | 0x8000000000000000;
  cVar10._8_8_ = (ulonglong)(uVar2 + 0x3fff + uVar7) & 0xffff;
  return cVar10;
}

