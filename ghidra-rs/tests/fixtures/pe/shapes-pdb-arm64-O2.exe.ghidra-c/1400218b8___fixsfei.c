
undefined1 __fixsfei(uchar *param_1,ulong64 param_2,float param_3)

{
  uint *puVar1;
  float fVar2;
  int iVar3;
  uint uVar4;
  bool bVar5;
  uchar *puVar6;
  uchar *extraout_x0;
  uint uVar7;
  float fVar8;
  int iVar9;
  uint uVar10;
  longlong lVar11;
  longlong lVar12;
  uchar *puVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  undefined1 auVar16 [16];
  
  uVar7 = 1;
  if ((param_2 != 0) &&
     (uVar4 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar7 = uVar4 & 0x1ffff, (uVar4 & 0x1fff0) != 0)) {
    uVar7 = 0x10;
  }
  uVar4 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar4 = uVar4 + 1;
  }
  uVar7 = (uVar4 + uVar7) - 1 & -uVar7;
  uVar4 = uVar7 >> 2;
  uVar14 = (ulonglong)uVar4 & 0x3fff;
  if (uVar14 < 2) {
    if ((uVar4 & 0x3fff) == 0) goto LAB_140021ae4;
    if (uVar14 == 1) {
      *(int *)param_1 = (int)param_3;
      goto LAB_140021ae4;
    }
  }
  else {
    if (uVar14 == 4) {
      auVar16 = (undefined1  [16])__fixsfti(param_3);
      *(int *)param_1 = auVar16._0_4_;
      *(int *)(param_1 + 0xc) = auVar16._12_4_;
      *(longlong *)(param_1 + 4) = auVar16._4_8_;
      param_1 = auVar16._0_8_;
      goto LAB_140021ae4;
    }
    if (uVar14 == 3) {
      auVar16 = (undefined1  [16])__fixsfti(param_3);
      *(int *)param_1 = auVar16._0_4_;
      *(longlong *)(param_1 + 4) = auVar16._4_8_;
      param_1 = auVar16._0_8_;
      goto LAB_140021ae4;
    }
    if (uVar14 == 2) {
      *(longlong *)param_1 = (longlong)param_3;
      goto LAB_140021ae4;
    }
  }
  uVar15 = (ulonglong)uVar7 & 0xffff;
  uVar7 = (uint)param_3 >> 0x17 & 0xff;
  if (uVar7 == 0xff) {
    iVar9 = 0;
    fVar8 = param_3;
  }
  else {
    uVar10 = (uint)LZCOUNT((int)param_3 << 9);
    uVar4 = (int)param_3 << (ulonglong)(uVar10 + 1 & 0x1f) & 0x7fffff;
    if (0x15 < (uVar10 & 0x1f)) {
      uVar4 = 0;
    }
    bVar5 = ((uint)param_3 & 0x7fffff) != 0;
    fVar2 = param_3;
    if (bVar5) {
      fVar2 = (float)((uint)param_3 & 0x80000000 | uVar4 | 0x3f000000);
    }
    iVar3 = 0;
    if (bVar5) {
      iVar3 = -0x7e - uVar10;
    }
    iVar9 = uVar7 - 0x7e;
    fVar8 = (float)((uint)param_3 & 0x807fffff | 0x3f000000);
    if (uVar7 == 0) {
      iVar9 = iVar3;
      fVar8 = fVar2;
    }
  }
  uVar7 = 0x18;
  if ((longlong)iVar9 == uVar15 * 8) {
    uVar7 = 0x19;
  }
  puVar6 = (uchar *)(ulonglong)uVar7;
  uVar10 = iVar9 - uVar7;
  uVar4 = uVar10 & ((int)uVar10 >> 0x1f ^ 0xffffffffU);
  if (uVar10 != 0 && (int)uVar7 <= iVar9) {
    param_3 = ldexp__func_89(fVar8,uVar7);
    puVar6 = extraout_x0;
  }
  lVar11 = (ulonglong)(uVar4 >> 5) * 4;
  iVar9 = (int)param_3 >> 0x18;
  if ((ulonglong)(uVar4 >> 5) != 0) {
    lVar12 = lVar11;
    puVar13 = param_1;
    do {
      lVar12 = lVar12 + -4;
      puVar13[0] = '\0';
      puVar13[1] = '\0';
      puVar13[2] = '\0';
      puVar13[3] = '\0';
      puVar13 = puVar13 + 4;
    } while (lVar12 != 0);
  }
  *(int *)(param_1 + lVar11) = iVar9 << (ulonglong)(uVar4 & 0x1f);
  lVar11 = lVar11 + 4;
  do {
    *(int *)(param_1 + lVar11) = iVar9;
    lVar11 = lVar11 + 4;
  } while (uVar14 * 4 != lVar11);
  if ((int)uVar15 == 0) {
    param_1 = (uchar *)0x1;
  }
  puVar1 = (uint *)(param_1 + (uVar4 >> 3));
  uVar7 = ((int)param_3 & 0x1ffffffU) << (ulonglong)(uVar4 & 7) |
          (uint)(byte)*puVar1 & (-1 << ((ulonglong)uVar4 & 7) ^ 0xffffffffU);
  if ((~uVar4 & 7) != 0) {
    uVar7 = uVar7 | ((uint)*(byte *)((longlong)puVar1 + 3) & -2 << (ulonglong)(uVar4 & 7)) << 0x18;
  }
  *puVar1 = uVar7;
  param_1 = puVar6;
LAB_140021ae4:
  return (char)param_1;
}

