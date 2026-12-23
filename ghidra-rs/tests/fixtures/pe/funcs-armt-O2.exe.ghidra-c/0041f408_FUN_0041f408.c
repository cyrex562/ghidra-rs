
uint FUN_0041f408(uint param_1,uint param_2)

{
  ulonglong uVar1;
  longlong lVar2;
  ulonglong uVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  bool bVar17;
  bool bVar18;
  ulonglong in_d0;
  
  uVar4 = (uint)(in_d0 >> 0x20);
  uVar7 = (uint)in_d0;
  uVar16 = (uVar4 & 0x7fffffff) >> 0x14;
  uVar8 = uVar16 - 0x7ff;
  uVar11 = param_2 & 0xfffff;
  uVar13 = uVar4 & 0xfffff;
  uVar15 = (param_2 & 0x7fffffff) >> 0x14;
  bVar18 = 0xfffff801 < uVar8;
  if (bVar18) {
    uVar8 = uVar15 - 0x7ff;
  }
  if (bVar18 && 0xfffff801 < uVar8) {
    iVar5 = 0;
  }
  else {
    uVar4 = uVar4 & 0x7fffffff;
    if (0x7ff00000 < uVar4 || uVar4 + 0x80100000 < (uint)(uVar7 != 0)) {
      return uVar7;
    }
    uVar8 = param_2 & 0x7fffffff;
    if (0x7ff00000 < uVar8 || uVar8 + 0x80100000 < (uint)(param_1 != 0)) {
      return param_1;
    }
    if (uVar4 == 0x7ff00000 && uVar7 == 0) {
      if (param_1 == 0 && uVar8 == 0) {
        return 0;
      }
      return 0;
    }
    if (uVar8 == 0x7ff00000 && param_1 == 0) {
      if (uVar7 == 0 && (in_d0 & 0x7fffffff00000000) == 0) {
        return 0;
      }
      return 0;
    }
    bVar18 = (in_d0 & 0x7fffffff00000000) == 0;
    bVar17 = uVar7 == 0 && bVar18;
    if (uVar7 != 0 || !bVar18) {
      bVar17 = param_1 == 0 && uVar8 == 0;
    }
    if (bVar17) {
      return 0;
    }
    if (uVar4 < 0x100000) {
      iVar5 = LZCOUNT(uVar7) + 0x20;
      if ((in_d0 & 0xfffff00000000) != 0) {
        iVar5 = LZCOUNT(uVar13);
      }
      uVar4 = iVar5 + 0x75U & 0x7f;
      iVar5 = 1 - uVar4;
      uVar13 = uVar7 >> (0x20 - uVar4 & 0xff) | uVar13 << uVar4;
      uVar10 = uVar4 - 0x20;
      if (-1 < (int)uVar10) {
        uVar13 = uVar7 << (uVar10 & 0xff);
      }
      uVar7 = uVar7 << uVar4;
      if (-1 < (int)uVar10) {
        uVar7 = 0;
      }
    }
    else {
      iVar5 = 0;
    }
    if (uVar8 < 0x100000) {
      iVar6 = LZCOUNT(param_1) + 0x20;
      if (uVar11 != 0) {
        iVar6 = LZCOUNT(uVar11);
      }
      uVar8 = iVar6 + 0x75U & 0x7f;
      uVar11 = param_1 >> (0x20 - uVar8 & 0xff) | uVar11 << uVar8;
      uVar4 = uVar8 - 0x20;
      if (-1 < (int)uVar4) {
        uVar11 = param_1 << (uVar4 & 0xff);
      }
      param_1 = param_1 << uVar8;
      if (-1 < (int)uVar4) {
        param_1 = 0;
      }
      iVar5 = (iVar5 - uVar8) + 1;
    }
  }
  uVar4 = uVar11 << 0xb | param_1 >> 0x15 | 0x80000000;
  uVar1 = (ulonglong)(uVar13 | 0x100000) * (ulonglong)(param_1 << 0xb);
  uVar14 = (uint)uVar1;
  lVar2 = (ulonglong)(param_1 << 0xb) * (ulonglong)uVar7;
  uVar8 = (uint)lVar2;
  uVar9 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar3 = (ulonglong)uVar4 * (ulonglong)uVar7;
  uVar10 = (uint)uVar3;
  uVar7 = uVar10 + uVar9;
  uVar11 = uVar7 + uVar14;
  iVar5 = uVar16 + uVar15 + iVar5;
  lVar2 = (ulonglong)uVar4 * (ulonglong)(uVar13 | 0x100000) + (uVar1 >> 0x20) + (uVar3 >> 0x20) +
          (ulonglong)((uint)CARRY4(uVar10,uVar9) + (uint)CARRY4(uVar7,uVar14));
  iVar12 = (int)((ulonglong)lVar2 >> 0x20);
  iVar6 = iVar5 + -0x3ff;
  if (iVar12 * 0x800 < 0) {
    iVar6 = iVar5 + -0x3fe;
    uVar4 = uVar11;
  }
  else {
    uVar4 = uVar11 * 2 | uVar8 >> 0x1f;
    uVar8 = uVar8 << 1;
    lVar2 = CONCAT44(iVar12 * 2 | (uint)lVar2 >> 0x1f,(uint)lVar2 * 2 | uVar11 >> 0x1f);
  }
  if (0x7fe < iVar6) {
    return 0;
  }
  uVar11 = (uint)((ulonglong)lVar2 >> 0x20);
  uVar7 = (uint)lVar2;
  if (iVar6 < 1) {
    uVar13 = -iVar6 + 1;
    if (0x3f < uVar13) {
      return 0;
    }
    uVar10 = iVar6 - 1U & 0x3f;
    uVar15 = uVar7 >> (0x20 - uVar10 & 0xff) | uVar11 << uVar10;
    uVar16 = uVar10 - 0x20;
    bVar18 = -1 < (int)uVar16;
    if (bVar18) {
      uVar15 = uVar7 << (uVar16 & 0xff);
    }
    uVar9 = uVar8 >> (uVar13 & 0xff) | uVar4 << (0x20 - uVar13 & 0xff);
    uVar14 = uVar8 >> (0x20 - uVar10 & 0xff) | uVar4 << uVar10;
    if (bVar18) {
      uVar14 = uVar8 << (uVar16 & 0xff);
    }
    iVar5 = uVar8 << uVar10;
    if (bVar18) {
      iVar5 = 0;
    }
    uVar10 = uVar7 << uVar10;
    if (bVar18) {
      uVar10 = 0;
    }
    uVar16 = -iVar6 - 0x1f;
    if (-1 < (int)uVar16) {
      uVar9 = uVar4 >> (uVar16 & 0xff);
    }
    uVar8 = uVar9 | uVar10 | (uint)(iVar5 != 0 || uVar14 != 0);
    uVar7 = uVar11 << (0x20 - uVar13 & 0xff) | uVar7 >> (uVar13 & 0xff);
    uVar4 = uVar4 >> (uVar13 & 0xff);
    if (-1 < (int)uVar16) {
      uVar7 = uVar11 >> (uVar16 & 0xff);
      uVar4 = 0;
    }
    uVar4 = uVar15 | uVar4;
  }
  uVar11 = uVar7 + 1;
  if (uVar4 < 0x80000000 || 0x80000000 - uVar4 < (uint)(uVar8 == 0)) {
    uVar11 = uVar7;
  }
  uVar7 = (uVar11 & 1) + uVar11;
  if (uVar4 != 0x80000000 || uVar8 != 0) {
    uVar7 = uVar11;
  }
  return uVar7;
}

