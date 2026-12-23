
void FUN_140021468(undefined1 param_1 [16],longlong *param_2,ulonglong param_3)

{
  byte *pbVar1;
  double dVar2;
  uint uVar3;
  int iVar4;
  int iVar5;
  double dVar6;
  uint uVar7;
  uint uVar8;
  int *piVar9;
  ulonglong uVar10;
  longlong lVar11;
  longlong *plVar12;
  ulonglong uVar13;
  ulonglong uVar14;
  double dVar15;
  undefined1 auVar16 [16];
  
  dVar15 = param_1._0_8_;
  uVar7 = 1;
  if ((param_3 != 0) &&
     (uVar8 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_3 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar7 = uVar8 & 0x1ffff, (uVar8 & 0x1fff0) != 0)) {
    uVar7 = 0x10;
  }
  uVar8 = (uint)param_3 >> 3 & 0x1fff;
  if ((param_3 & 7) != 0) {
    uVar8 = uVar8 + 1;
  }
  uVar7 = (uVar8 + uVar7) - 1 & -uVar7;
  uVar8 = uVar7 >> 2;
  uVar13 = (ulonglong)uVar8 & 0x3fff;
  if (uVar13 < 2) {
    if ((uVar8 & 0x3fff) == 0) {
      return;
    }
    if (uVar13 == 1) {
      *(int *)param_2 = (int)dVar15;
      return;
    }
  }
  else {
    if (uVar13 == 4) {
      auVar16 = FUN_14002172c((ulonglong)dVar15);
      *(int *)param_2 = auVar16._0_4_;
      *(int *)((longlong)param_2 + 0xc) = auVar16._12_4_;
      *(longlong *)((longlong)param_2 + 4) = auVar16._4_8_;
      return;
    }
    if (uVar13 == 3) {
      auVar16 = FUN_14002172c((ulonglong)dVar15);
      *(int *)param_2 = auVar16._0_4_;
      *(longlong *)((longlong)param_2 + 4) = auVar16._4_8_;
      return;
    }
    if (uVar13 == 2) {
      *param_2 = (longlong)dVar15;
      return;
    }
  }
  uVar14 = (ulonglong)uVar7 & 0xffff;
  uVar7 = param_1._4_4_ >> 0x14 & 0x7ff;
  if (uVar7 == 0x7ff) {
    iVar5 = 0;
    dVar6 = dVar15;
  }
  else {
    uVar8 = (uint)LZCOUNT((longlong)dVar15 << 0xc);
    uVar10 = (longlong)dVar15 << ((ulonglong)(uVar8 + 1) & 0x3f) & 0xfffffffffffff;
    if (0x32 < (uVar8 & 0x3f)) {
      uVar10 = 0;
    }
    dVar2 = dVar15;
    iVar4 = 0;
    if (((ulonglong)dVar15 & 0xfffffffffffff) != 0) {
      dVar2 = (double)((ulonglong)dVar15 & 0x8000000000000000 | uVar10 | 0x3fe0000000000000);
      iVar4 = -0x3fe - uVar8;
    }
    dVar6 = (double)((ulonglong)dVar15 & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar5 = uVar7 - 0x3fe;
    if (uVar7 == 0) {
      dVar6 = dVar2;
      iVar5 = iVar4;
    }
  }
  uVar7 = 0x35;
  if ((longlong)iVar5 == uVar14 * 8) {
    uVar7 = 0x36;
  }
  uVar3 = iVar5 - uVar7;
  uVar8 = uVar3 & ((int)uVar3 >> 0x1f ^ 0xffffffffU);
  if (uVar3 != 0 && (int)uVar7 <= iVar5) {
    auVar16._8_8_ = 0;
    auVar16._0_8_ = dVar6;
    auVar16 = FUN_140008b58(auVar16,uVar7);
    dVar15 = auVar16._0_8_;
  }
  uVar10 = (ulonglong)(uVar8 >> 5);
  if (uVar10 != 0) {
    lVar11 = uVar10 << 2;
    plVar12 = param_2;
    do {
      lVar11 = lVar11 + -4;
      *(undefined4 *)plVar12 = 0;
      plVar12 = (longlong *)((longlong)plVar12 + 4);
    } while (lVar11 != 0);
  }
  iVar5 = (int)((longlong)dVar15 >> 0x35);
  *(int *)((longlong)param_2 + uVar10 * 4) = iVar5 << (ulonglong)(uVar8 & 0x1f);
  if (uVar13 != uVar10 + 1) {
    lVar11 = uVar13 * 4 + uVar10 * -4 + -4;
    piVar9 = (int *)((longlong)param_2 + (uVar10 + 1) * 4);
    do {
      lVar11 = lVar11 + -4;
      *piVar9 = iVar5;
      piVar9 = piVar9 + 1;
    } while (lVar11 != 0);
  }
  if ((int)uVar14 == 0) {
    param_2 = (longlong *)0x1;
  }
  uVar14 = (longlong)dVar15 & 0x3fffffffffffff;
  pbVar1 = (byte *)((longlong)param_2 + (ulonglong)(uVar8 >> 3));
  uVar13 = uVar14 << ((ulonglong)uVar8 & 7) & 0xffffffffffffff |
           (ulonglong)*pbVar1 & (ulonglong)(uint)~(-1 << ((ulonglong)uVar8 & 7));
  if ((uVar8 & 7) < 3) {
    if ((uVar8 & 7) != 2) {
      uVar13 = uVar13 | (ulonglong)((uint)pbVar1[6] & -2 << (ulonglong)(uVar8 + 5 & 7)) << 0x30;
    }
  }
  else {
    uVar7 = uVar8 + 6 & 7;
    pbVar1[7] = (pbVar1[7] >> (ulonglong)uVar7) << (ulonglong)uVar7 |
                (byte)(uVar14 >> ((ulonglong)(0x36 - (uVar8 + 6 & 7)) & 0x3f));
  }
  *pbVar1 = (byte)uVar13;
  pbVar1[1] = (byte)(uVar13 >> 8);
  pbVar1[2] = (byte)(uVar13 >> 0x10);
  pbVar1[3] = (byte)(uVar13 >> 0x18);
  pbVar1[4] = (byte)(uVar13 >> 0x20);
  pbVar1[5] = (byte)(uVar13 >> 0x28);
  pbVar1[6] = (byte)(uVar13 >> 0x30);
  return;
}

