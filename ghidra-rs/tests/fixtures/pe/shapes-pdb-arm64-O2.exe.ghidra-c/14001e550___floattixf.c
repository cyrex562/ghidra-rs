
compiler_rt_f80__struct_2_Abi __floattixf(ulong128 param_1)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  bool bVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  uint uVar10;
  ulonglong uVar11;
  compiler_rt_f80__struct_2_Abi cVar12;
  
  uVar8 = SUB168((undefined1  [16])param_1 >> 0x40,0);
  uVar9 = (ulonglong)param_1;
  if (uVar9 == 0 && uVar8 == 0) {
    return (compiler_rt_f80__struct_2_Abi)ZEXT816(0);
  }
  uVar7 = (longlong)uVar8 >> 0x3f;
  uVar5 = (uVar9 ^ uVar7) - uVar7;
  uVar7 = (uVar8 ^ uVar7) - (uVar7 + ((uVar9 ^ uVar7) < uVar7));
  uVar10 = (uint)LZCOUNT(uVar7);
  if (uVar7 == 0) {
    uVar10 = (int)LZCOUNT(uVar5) + 0x40;
  }
  uVar2 = uVar10 ^ 0x7f;
  if (uVar2 < 0x40) {
    uVar10 = uVar10 ^ 0x40;
    uVar8 = uVar5 << ((ulonglong)uVar10 & 0x3f);
    bVar6 = (uVar10 & 0x40) == 0;
    uVar9 = uVar8;
    if (bVar6) {
      uVar9 = uVar7 << ((ulonglong)uVar10 & 0x3f) | (uVar5 >> 1) >> ((ulonglong)uVar2 & 0x3f);
    }
    uVar10 = (uint)uVar9;
    uVar9 = 0;
    if (bVar6) {
      uVar9 = uVar8;
    }
  }
  else {
    uVar8 = (uVar8 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar8 & 0x5555555555555555) << 1;
    uVar8 = (uVar8 & 0xcccccccccccccccc) >> 2 | (uVar8 & 0x3333333333333333) << 2;
    uVar8 = (uVar8 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar8 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar8 = (uVar8 & 0xff00ff00ff00ff00) >> 8 | (uVar8 & 0xff00ff00ff00ff) << 8;
    uVar8 = (uVar8 & 0xffff0000ffff0000) >> 0x10 | (uVar8 & 0xffff0000ffff) << 0x10;
    uVar4 = (uVar9 & 0xaaaaaaaaaaaaaaaa) >> 1 | (uVar9 & 0x5555555555555555) << 1;
    uVar4 = (uVar4 & 0xcccccccccccccccc) >> 2 | (uVar4 & 0x3333333333333333) << 2;
    uVar4 = (uVar4 & 0xf0f0f0f0f0f0f0f0) >> 4 | (uVar4 & 0xf0f0f0f0f0f0f0f) << 4;
    uVar4 = (uVar4 & 0xff00ff00ff00ff00) >> 8 | (uVar4 & 0xff00ff00ff00ff) << 8;
    uVar4 = (uVar4 & 0xffff0000ffff0000) >> 0x10 | (uVar4 & 0xffff0000ffff) << 0x10;
    uVar3 = uVar10 ^ 0x3f;
    uVar11 = uVar7 >> ((ulonglong)uVar3 & 0x3f);
    uVar1 = (uint)LZCOUNT(uVar4 >> 0x20 | uVar4 << 0x20);
    if (uVar9 == 0) {
      uVar1 = (int)LZCOUNT(uVar8 >> 0x20 | uVar8 << 0x20) + 0x40;
    }
    bVar6 = (uVar3 & 0x40) == 0;
    uVar9 = uVar11;
    if (bVar6) {
      uVar9 = uVar7 * 2 << ((ulonglong)uVar10 & 0x3f) | uVar5 >> ((ulonglong)uVar3 & 0x3f);
    }
    uVar8 = 0;
    if (bVar6) {
      uVar8 = uVar11;
    }
    if (uVar9 == 0xffffffffffffffff) {
      uVar8 = uVar8 + 1;
    }
    uVar10 = (uint)(uVar8 >> 1) & 0x7fff;
    uVar9 = (uVar9 + 1 >> 1 | uVar8 << 0x3f) &
            ((ulonglong)(uVar1 == (uVar3 & 0x7f)) ^ 0xffffffffffffffff);
  }
  cVar12.mantissa = uVar9 | 0x8000000000000000;
  cVar12._8_8_ = (ulonglong)
                 (uVar2 + 0x3fff + uVar10 | SUB164((undefined1  [16])param_1 >> 0x7f,0) & 0xffff8000
                 ) & 0xffff;
  return cVar12;
}

