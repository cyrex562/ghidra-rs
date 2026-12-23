
undefined4 FUN_0042083a(void)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  double in_d0;
  double in_d1;
  double dVar13;
  double dVar14;
  
  dVar13 = -in_d1;
  uVar3 = (uint)((ulonglong)in_d0 >> 0x20);
  uVar1 = SUB84(in_d0,0);
  uVar11 = (uint)((ulonglong)dVar13 >> 0x20);
  uVar12 = SUB84(dVar13,0);
  uVar6 = uVar3 & 0x7fffffff;
  uVar9 = uVar11 & 0x7fffffff;
  if ((uVar6 + 0x80100000 < 0x80100001 && (uVar1 != 0) <= uVar6) ||
     (uVar9 + 0x80100000 < 0x80100001 && (uVar12 != 0) <= uVar9)) {
    if (0x7ff00000 < uVar6 || uVar6 + 0x80100000 < (uint)(uVar1 != 0)) {
      dVar14 = (double)((ulonglong)in_d0 & 0xffffffff);
      goto LAB_0042107c;
    }
    if (0x7ff00000 < uVar9 || uVar9 + 0x80100000 < (uint)(uVar12 != 0)) {
      dVar14 = (double)((ulonglong)dVar13 & 0xffffffff);
      goto LAB_0042107c;
    }
    if (uVar6 == 0x7ff00000 && uVar1 == 0) {
      if (uVar12 == uVar1 && (uVar3 ^ uVar11) == 0x80000000) {
        in_d0 = 0.0;
      }
      dVar14 = in_d0;
      goto LAB_0042107c;
    }
    dVar14 = dVar13;
    if (uVar9 == 0x7ff00000 && uVar12 == 0) goto LAB_0042107c;
    if (uVar1 == 0 && ((ulonglong)in_d0 & 0x7fffffff00000000) == 0) {
      if (uVar12 == 0 && ((ulonglong)dVar13 & 0x7fffffff00000000) == 0) {
        dVar14 = (double)(ulonglong)(uVar12 & uVar1);
      }
      goto LAB_0042107c;
    }
    dVar14 = in_d0;
    if (uVar12 == 0 && ((ulonglong)dVar13 & 0x7fffffff00000000) == 0) goto LAB_0042107c;
  }
  dVar14 = in_d0;
  if (uVar6 <= uVar9 && (uint)(uVar12 <= uVar1) <= uVar6 - uVar9) {
    dVar14 = dVar13;
    dVar13 = in_d0;
  }
  uVar6 = (uint)((ulonglong)dVar13 >> 0x20);
  uVar1 = SUB84(dVar13,0);
  uVar5 = (uint)((ulonglong)dVar14 >> 0x20);
  uVar9 = SUB84(dVar14,0);
  uVar12 = (uVar5 & 0x7fffffff) >> 0x14;
  uVar5 = uVar5 & 0xfffff;
  uVar7 = (uVar6 & 0x7fffffff) >> 0x14;
  if (uVar12 == 0) {
    iVar2 = LZCOUNT(uVar9) + 0x20;
    if (((ulonglong)dVar14 & 0xfffff00000000) != 0) {
      iVar2 = LZCOUNT(uVar5);
    }
    uVar8 = iVar2 + 0x75U & 0x7f;
    uVar12 = 1 - uVar8;
    uVar5 = uVar9 >> (0x20 - uVar8 & 0xff) | uVar5 << uVar8;
    uVar4 = uVar8 - 0x20;
    if (-1 < (int)uVar4) {
      uVar5 = uVar9 << (uVar4 & 0xff);
    }
    uVar9 = uVar9 << uVar8;
    if (-1 < (int)uVar4) {
      uVar9 = 0;
    }
  }
  uVar8 = uVar6 & 0xfffff;
  if (uVar7 == 0) {
    iVar2 = LZCOUNT(uVar1) + 0x20;
    if (((ulonglong)dVar13 & 0xfffff00000000) != 0) {
      iVar2 = LZCOUNT(uVar6 & 0xfffff);
    }
    uVar4 = iVar2 + 0x75U & 0x7f;
    uVar7 = 1 - uVar4;
    uVar8 = uVar1 >> (0x20 - uVar4 & 0xff) | (uVar6 & 0xfffff) << uVar4;
    uVar6 = uVar4 - 0x20;
    if (-1 < (int)uVar6) {
      uVar8 = uVar1 << (uVar6 & 0xff);
    }
    uVar1 = uVar1 << uVar4;
    if (-1 < (int)uVar6) {
      uVar1 = 0;
    }
  }
  uVar4 = uVar1 << 3;
  uVar6 = uVar8 << 3 | uVar1 >> 0x1d | 0x800000;
  if (uVar12 != uVar7) {
    uVar7 = uVar12 - uVar7;
    if (uVar7 < 0x40) {
      uVar8 = -uVar7 & 0x3f;
      uVar1 = uVar8 - 0x20;
      uVar10 = uVar4 >> (0x20 - uVar8 & 0xff) | uVar6 << uVar8;
      if (-1 < (int)uVar1) {
        uVar10 = uVar4 << (uVar1 & 0xff);
      }
      iVar2 = uVar4 << uVar8;
      if (-1 < (int)uVar1) {
        iVar2 = 0;
      }
      uVar4 = uVar4 >> (uVar7 & 0xff) | uVar6 << (0x20 - uVar7 & 0xff);
      uVar1 = uVar7 - 0x20;
      if (-1 < (int)uVar1) {
        uVar4 = uVar6 >> (uVar1 & 0xff);
      }
      uVar6 = uVar6 >> (uVar7 & 0xff);
      uVar4 = uVar4 | (iVar2 != 0 || uVar10 != 0);
      if (-1 < (int)uVar1) {
        uVar6 = 0;
      }
    }
    else {
      uVar6 = 0;
      uVar4 = 1;
    }
  }
  uVar1 = uVar5 << 3 | uVar9 >> 0x1d | 0x800000;
  uVar9 = uVar9 * 8;
  if ((int)(uVar11 ^ uVar3) < 0) {
    uVar11 = uVar9 - uVar4;
    uVar3 = (uVar1 - uVar6) - (uint)(uVar9 < uVar4);
    dVar14 = 0.0;
    if (uVar1 == uVar6 && uVar9 == uVar4) goto LAB_0042107c;
    if (uVar3 >> 0x17 != 0) goto LAB_00420fbe;
    iVar2 = LZCOUNT(uVar11) + 0x20;
    if (uVar3 != 0) {
      iVar2 = LZCOUNT(uVar3);
    }
    uVar9 = iVar2 - 8;
    uVar12 = uVar12 - uVar9;
    uVar6 = iVar2 - 0x28;
    uVar3 = uVar3 << (uVar9 & 0xff) | uVar11 >> (0x28U - iVar2 & 0xff);
    if (-1 < (int)uVar6) {
      uVar3 = uVar11 << (uVar6 & 0xff);
    }
    uVar11 = uVar11 << (uVar9 & 0xff);
    if (-1 < (int)uVar6) {
      uVar11 = 0;
    }
  }
  else {
    uVar11 = uVar4 + uVar9;
    uVar3 = uVar6 + uVar1 + CARRY4(uVar4,uVar9);
    if ((int)(uVar3 * 0x80) < 0) {
      uVar6 = uVar3 & 1;
      uVar3 = uVar3 >> 1;
      uVar12 = uVar12 + 1;
      uVar11 = (uint)(uVar6 != 0) << 0x1f | uVar11 >> 1 | uVar4 & 1;
    }
LAB_00420fbe:
    if (0x7fe < (int)uVar12) {
      dVar14 = 0.0;
      goto LAB_0042107c;
    }
  }
  if ((int)uVar12 < 1) {
    uVar6 = uVar11 >> (4 - uVar12 & 0xff) | uVar3 << (0x20 - (4 - uVar12) & 0xff);
    if (-1 < (int)(-uVar12 - 0x1c)) {
      uVar6 = uVar3 >> (-uVar12 - 0x1c & 0xff);
    }
    dVar14 = (double)(ulonglong)uVar6;
  }
  else {
    uVar6 = uVar11 >> 3 | uVar3 << 0x1d;
    uVar3 = uVar6 + 1;
    if ((uVar11 & 7) < 5) {
      uVar3 = uVar6;
    }
    uVar6 = (uVar3 & 1) + uVar3;
    if ((uVar11 & 7) != 4) {
      uVar6 = uVar3;
    }
    dVar14 = (double)(ulonglong)uVar6;
  }
LAB_0042107c:
  return SUB84(dVar14,0);
}

