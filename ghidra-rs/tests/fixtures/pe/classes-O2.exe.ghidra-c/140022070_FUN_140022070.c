
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

double FUN_140022070(void)

{
  longlong lVar1;
  uint uVar2;
  byte bVar3;
  double dVar4;
  ulonglong uVar5;
  double dVar6;
  int iVar7;
  uint uVar8;
  double dVar9;
  int iVar10;
  ulonglong uVar11;
  undefined1 in_XMM0 [16];
  double dVar12;
  undefined1 in_XMM1 [16];
  double dVar13;
  double dVar14;
  undefined1 in_XMM2 [16];
  double dVar15;
  double unaff_XMM6_Qa;
  
  dVar4 = in_XMM0._0_8_;
  uVar8 = in_XMM0._4_4_;
  dVar6 = in_XMM1._0_8_;
  if (0x7fe < (uVar8 >> 0x14 & 0x7ff)) {
    return unaff_XMM6_Qa;
  }
  if (0x7fefffffffffffff < (ulonglong)ABS(dVar6)) {
    return unaff_XMM6_Qa;
  }
  dVar9 = in_XMM2._0_8_;
  if (0x7fefffffffffffff < (ulonglong)ABS(dVar9)) {
    return unaff_XMM6_Qa;
  }
  if ((dVar4 == 0.0) && (!NAN(dVar4))) {
    return unaff_XMM6_Qa;
  }
  if ((dVar6 == 0.0) && (!NAN(dVar6))) {
    return unaff_XMM6_Qa;
  }
  if ((dVar9 == 0.0) && (!NAN(dVar9))) {
    return unaff_XMM6_Qa;
  }
  iVar7 = 0;
  if ((~(uVar8 >> 0x14) & 0x7ff) != 0) {
    if ((uVar8 >> 0x14 & 0x7ff) != 0) {
      dVar4 = (double)((ulonglong)dVar4 & 0x800fffffffffffff | 0x3fe0000000000000);
      iVar10 = (uVar8 >> 0x14 & 0x7ff) - 0x3fe;
      goto LAB_1400221b6;
    }
    uVar5 = (longlong)dVar4 << 0xc;
    if (uVar5 != 0) {
      uVar11 = 0x3f;
      if (uVar5 != 0) {
        for (; uVar5 >> uVar11 == 0; uVar11 = uVar11 - 1) {
        }
      }
      bVar3 = (byte)(uVar11 ^ 0x3f);
      uVar5 = 0;
      if (bVar3 < 0x33) {
        uVar5 = (longlong)dVar4 << (bVar3 + 1 & 0x3f) & 0xfffffffffffff;
      }
      dVar4 = (double)(uVar5 | (ulonglong)dVar4 & 0x8000000000000000 | 0x3fe0000000000000);
      iVar10 = -0x3fe - (int)(uVar11 ^ 0x3f);
      goto LAB_1400221b6;
    }
  }
  iVar10 = 0;
LAB_1400221b6:
  uVar8 = in_XMM1._4_4_ >> 0x14;
  if ((~uVar8 & 0x7ff) != 0) {
    if ((uVar8 & 0x7ff) == 0) {
      uVar5 = (longlong)dVar6 << 0xc;
      if (uVar5 != 0) {
        uVar11 = 0x3f;
        if (uVar5 != 0) {
          for (; uVar5 >> uVar11 == 0; uVar11 = uVar11 - 1) {
          }
        }
        bVar3 = (byte)(uVar11 ^ 0x3f);
        uVar5 = 0;
        if (bVar3 < 0x33) {
          uVar5 = (longlong)dVar6 << (bVar3 + 1 & 0x3f) & 0xfffffffffffff;
        }
        dVar6 = (double)(uVar5 | (ulonglong)dVar6 & 0x8000000000000000 | 0x3fe0000000000000);
        iVar7 = -0x3fe - (int)(uVar11 ^ 0x3f);
      }
    }
    else {
      dVar6 = (double)((ulonglong)dVar6 & 0x800fffffffffffff | 0x3fe0000000000000);
      iVar7 = (in_XMM1._4_4_ >> 0x14 & 0x7ff) - 0x3fe;
    }
  }
  uVar5 = 0;
  uVar8 = in_XMM2._4_4_ >> 0x14;
  if ((~uVar8 & 0x7ff) != 0) {
    if ((uVar8 & 0x7ff) == 0) {
      uVar11 = (longlong)dVar9 << 0xc;
      if (uVar11 != 0) {
        uVar5 = 0x3f;
        if (uVar11 != 0) {
          for (; uVar11 >> uVar5 == 0; uVar5 = uVar5 - 1) {
          }
        }
        bVar3 = (byte)(uVar5 ^ 0x3f);
        uVar11 = 0;
        if (bVar3 < 0x33) {
          uVar11 = (longlong)dVar9 << (bVar3 + 1 & 0x3f) & 0xfffffffffffff;
        }
        dVar9 = (double)(uVar11 | (ulonglong)dVar9 & 0x8000000000000000 | 0x3fe0000000000000);
        uVar5 = (ulonglong)(-(int)(uVar5 ^ 0x3f) - 0x3fe);
      }
    }
    else {
      dVar9 = (double)((ulonglong)dVar9 & 0x800fffffffffffff | 0x3fe0000000000000);
      uVar5 = (ulonglong)((in_XMM2._4_4_ >> 0x14 & 0x7ff) - 0x3fe);
    }
  }
  uVar8 = iVar7 + iVar10;
  iVar7 = uVar8 - (int)uVar5;
  if (iVar7 < 0x6b) {
    dVar9 = FUN_140016d60(uVar5,(ulonglong)(uint)-iVar7);
  }
  else {
    dVar9 = (double)((ulonglong)dVar9 & (ulonglong)DAT_140058e60 | (ulonglong)DAT_140058e70);
  }
  dVar12 = (dVar4 - dVar4 * 134217729.0) + dVar4 * 134217729.0;
  dVar13 = (dVar6 - dVar6 * 134217729.0) + dVar6 * 134217729.0;
  dVar15 = dVar13 * (dVar4 - dVar12) + dVar12 * (dVar6 - dVar13);
  dVar14 = dVar12 * dVar13 + dVar15;
  dVar6 = (dVar6 - dVar13) * (dVar4 - dVar12) + (dVar12 * dVar13 - dVar14) + dVar15;
  dVar4 = dVar14 + dVar9;
  if ((dVar4 == 0.0) && (!NAN(dVar4))) {
    FUN_140016d60(uVar5,(ulonglong)uVar8);
                    /* WARNING: Read-only address (ram,0x000140058e60) is written */
                    /* WARNING: Read-only address (ram,0x000140058e70) is written */
    return unaff_XMM6_Qa;
  }
  dVar12 = (dVar14 - (dVar4 - (dVar4 - dVar14))) + (dVar9 - (dVar4 - dVar14));
  dVar9 = dVar6 + dVar12;
  dVar6 = (dVar6 - (dVar9 - dVar12)) + (dVar12 - (dVar9 - (dVar9 - dVar12)));
  if (((dVar6 != 0.0) || (NAN(dVar6))) && (((ulonglong)dVar9 & 1) == 0)) {
    dVar9 = (double)(((longlong)dVar9 - (((ulonglong)dVar6 ^ (ulonglong)dVar9) >> 0x3e)) + 1);
  }
  dVar4 = ABS(dVar4);
  if ((ulonglong)dVar4 >> 0x34 == 0x7ff) {
    iVar7 = (0x7ff0000000000000 < (ulonglong)dVar4) + 0x7fffffff;
  }
  else {
    uVar2 = (uint)((ulonglong)dVar4 >> 0x20);
    if (uVar2 >> 0x14 == 0) {
      if (dVar4 == 0.0) {
        iVar7 = -0x80000000;
      }
      else {
        lVar1 = 0x3f;
        if (dVar4 != 0.0) {
          for (; (ulonglong)dVar4 >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        iVar7 = (int)lVar1 + -0x432;
      }
    }
    else {
      iVar7 = (uVar2 >> 0x14) - 0x3ff;
    }
  }
  if ((int)(iVar7 + uVar8) < -0x3fe) {
    FUN_1400224b0((ulonglong)dVar4,dVar9,uVar8);
    return unaff_XMM6_Qa;
  }
  FUN_140016d60(dVar4,(ulonglong)uVar8);
  return unaff_XMM6_Qa;
}

