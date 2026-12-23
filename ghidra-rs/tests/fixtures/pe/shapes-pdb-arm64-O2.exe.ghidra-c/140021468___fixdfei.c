
undefined1 __fixdfei(uchar *param_1,ulong64 param_2,double param_3)

{
  byte *pbVar1;
  double dVar2;
  uint uVar3;
  int iVar4;
  uchar *puVar5;
  uchar *extraout_x0;
  int iVar6;
  double dVar7;
  uint uVar8;
  uint uVar9;
  int *piVar10;
  ulonglong uVar11;
  longlong lVar12;
  uchar *puVar13;
  ulonglong uVar14;
  ulonglong uVar15;
  undefined1 auVar16 [16];
  
  uVar8 = 1;
  if ((param_2 != 0) &&
     (uVar9 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar8 = uVar9 & 0x1ffff, (uVar9 & 0x1fff0) != 0)) {
    uVar8 = 0x10;
  }
  uVar9 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar9 = uVar9 + 1;
  }
  uVar8 = (uVar9 + uVar8) - 1 & -uVar8;
  uVar9 = uVar8 >> 2;
  uVar14 = (ulonglong)uVar9 & 0x3fff;
  if (uVar14 < 2) {
    if ((uVar9 & 0x3fff) == 0) goto LAB_14002171c;
    if (uVar14 == 1) {
      *(int *)param_1 = (int)param_3;
      goto LAB_14002171c;
    }
  }
  else {
    if (uVar14 == 4) {
      auVar16 = (undefined1  [16])__fixdfti(param_3);
      *(int *)param_1 = auVar16._0_4_;
      *(int *)(param_1 + 0xc) = auVar16._12_4_;
      *(longlong *)(param_1 + 4) = auVar16._4_8_;
      param_1 = auVar16._0_8_;
      goto LAB_14002171c;
    }
    if (uVar14 == 3) {
      auVar16 = (undefined1  [16])__fixdfti(param_3);
      *(int *)param_1 = auVar16._0_4_;
      *(longlong *)(param_1 + 4) = auVar16._4_8_;
      param_1 = auVar16._0_8_;
      goto LAB_14002171c;
    }
    if (uVar14 == 2) {
      *(longlong *)param_1 = (longlong)param_3;
      goto LAB_14002171c;
    }
  }
  uVar15 = (ulonglong)uVar8 & 0xffff;
  uVar8 = (uint)((ulonglong)param_3 >> 0x34) & 0x7ff;
  if (uVar8 == 0x7ff) {
    iVar6 = 0;
    dVar7 = param_3;
  }
  else {
    uVar9 = (uint)LZCOUNT((longlong)param_3 << 0xc);
    uVar11 = (longlong)param_3 << ((ulonglong)(uVar9 + 1) & 0x3f) & 0xfffffffffffff;
    if (0x32 < (uVar9 & 0x3f)) {
      uVar11 = 0;
    }
    dVar2 = param_3;
    iVar4 = 0;
    if (((ulonglong)param_3 & 0xfffffffffffff) != 0) {
      dVar2 = (double)((ulonglong)param_3 & 0x8000000000000000 | uVar11 | 0x3fe0000000000000);
      iVar4 = -0x3fe - uVar9;
    }
    dVar7 = (double)((ulonglong)param_3 & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar6 = uVar8 - 0x3fe;
    if (uVar8 == 0) {
      dVar7 = dVar2;
      iVar6 = iVar4;
    }
  }
  uVar8 = 0x35;
  if ((longlong)iVar6 == uVar15 * 8) {
    uVar8 = 0x36;
  }
  puVar5 = (uchar *)(ulonglong)uVar8;
  uVar3 = iVar6 - uVar8;
  uVar9 = uVar3 & ((int)uVar3 >> 0x1f ^ 0xffffffffU);
  if (uVar3 != 0 && (int)uVar8 <= iVar6) {
    param_3 = ldexp__func_35(dVar7,uVar8);
    puVar5 = extraout_x0;
  }
  uVar11 = (ulonglong)(uVar9 >> 5);
  if (uVar11 != 0) {
    lVar12 = uVar11 << 2;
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
  iVar6 = (int)((longlong)param_3 >> 0x35);
  *(int *)(param_1 + uVar11 * 4) = iVar6 << (ulonglong)(uVar9 & 0x1f);
  if (uVar14 != uVar11 + 1) {
    lVar12 = uVar14 * 4 + uVar11 * -4 + -4;
    piVar10 = (int *)(param_1 + (uVar11 + 1) * 4);
    do {
      lVar12 = lVar12 + -4;
      *piVar10 = iVar6;
      piVar10 = piVar10 + 1;
    } while (lVar12 != 0);
  }
  if ((int)uVar15 == 0) {
    param_1 = (uchar *)0x1;
  }
  uVar15 = (longlong)param_3 & 0x3fffffffffffff;
  pbVar1 = param_1 + (uVar9 >> 3);
  uVar14 = uVar15 << ((ulonglong)uVar9 & 7) & 0xffffffffffffff |
           (ulonglong)*pbVar1 & (ulonglong)(uint)~(-1 << ((ulonglong)uVar9 & 7));
  if ((uVar9 & 7) < 3) {
    if ((uVar9 & 7) != 2) {
      uVar14 = uVar14 | (ulonglong)((uint)pbVar1[6] & -2 << (ulonglong)(uVar9 + 5 & 7)) << 0x30;
    }
  }
  else {
    uVar8 = uVar9 + 6 & 7;
    pbVar1[7] = (pbVar1[7] >> (ulonglong)uVar8) << (ulonglong)uVar8 |
                (byte)(uVar15 >> ((ulonglong)(0x36 - (uVar9 + 6 & 7)) & 0x3f));
  }
  *pbVar1 = (byte)uVar14;
  pbVar1[1] = (byte)(uVar14 >> 8);
  pbVar1[2] = (byte)(uVar14 >> 0x10);
  pbVar1[3] = (byte)(uVar14 >> 0x18);
  pbVar1[4] = (byte)(uVar14 >> 0x20);
  pbVar1[5] = (byte)(uVar14 >> 0x28);
  pbVar1[6] = (byte)(uVar14 >> 0x30);
  param_1 = puVar5;
LAB_14002171c:
  return (char)param_1;
}

