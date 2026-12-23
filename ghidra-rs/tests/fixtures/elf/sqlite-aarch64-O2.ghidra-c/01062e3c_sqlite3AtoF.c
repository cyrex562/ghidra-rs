
/* WARNING: Type propagation algorithm not settling */

int sqlite3AtoF(byte *param_1,double *param_2,uint param_3,uint param_4)

{
  bool bVar1;
  bool bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  undefined1 b [16];
  undefined1 a [16];
  undefined1 a_00 [16];
  int iVar6;
  byte *pbVar7;
  ulong uVar8;
  long lVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  long lVar13;
  int iVar14;
  int iVar15;
  int iVar16;
  double dVar17;
  f64 fVar18;
  undefined1 a_01 [16];
  undefined1 b_00 [16];
  undefined1 a_02 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  f128 fVar21;
  undefined4 uVar22;
  undefined4 uVar23;
  undefined8 uVar24;
  undefined8 uVar25;
  undefined8 uVar26;
  
  *param_2 = 0.0;
  if (param_3 == 0) {
    return 0;
  }
  if ((param_4 & 0xff) == 1) {
    lVar13 = 1;
    iVar6 = 1;
    pbVar7 = param_1;
  }
  else {
    uVar12 = 3 - (param_4 & 0xff);
    uVar8 = (ulong)uVar12;
    if ((int)uVar12 < (int)(param_3 & 0xfffffffe)) {
      uVar8 = (ulong)(int)uVar12;
      do {
        if (param_1[uVar8] != 0) {
          iVar6 = -100;
          goto LAB_01062eb0;
        }
        uVar8 = uVar8 + 2;
      } while ((long)uVar8 < (long)(int)(param_3 & 0xfffffffe));
      iVar6 = 1;
    }
    else {
      iVar6 = 1;
    }
LAB_01062eb0:
    param_3 = (uint)uVar8 ^ 1;
    lVar13 = 2;
    pbVar7 = param_1 + (param_4 & 1);
  }
  param_1 = param_1 + (int)param_3;
  while( true ) {
    if (param_1 <= pbVar7) {
      return 0;
    }
    bVar3 = *pbVar7;
    if ((sqlite3CtypeMap[bVar3] & 1) == 0) break;
    pbVar7 = pbVar7 + lVar13;
  }
  lVar9 = lVar13;
  if (bVar3 != 0x2b && bVar3 != 0x2d) {
    lVar9 = 0;
  }
  pbVar7 = pbVar7 + lVar9;
  if (param_1 <= pbVar7) {
    iVar16 = 0;
    bVar2 = true;
LAB_010630b8:
    dVar17 = -0.0;
    if (bVar3 != 0x2d) {
      dVar17 = 0.0;
    }
LAB_0106321c:
    *param_2 = dVar17;
    if ((((bVar2) && (pbVar7 == param_1)) && (0 < iVar16)) && (0 < iVar6)) {
      return iVar6;
    }
    if (iVar6 < 2) {
      return 0;
    }
    if (!(iVar6 != 3 && !bVar2)) {
      if (iVar16 < 1) {
        return 0;
      }
      return -1;
    }
    return 0;
  }
  iVar16 = 0;
  iVar10 = 0;
  lVar9 = 0;
LAB_01062f58:
  bVar4 = *pbVar7;
  if (0xfffffff5 < bVar4 - 0x3a) goto code_r0x01062f68;
  if (bVar4 == 0x2e) {
    iVar6 = iVar6 + 1;
    while ((pbVar7 = pbVar7 + lVar13, pbVar7 < param_1 && (0xfffffff5 < *pbVar7 - 0x3a))) {
      if (lVar9 < 0xccccccccccccccb) {
        lVar9 = ((ulong)*pbVar7 & 0xf) + lVar9 * 10;
        iVar10 = iVar10 + -1;
        iVar16 = iVar16 + 1;
      }
    }
  }
  if (pbVar7 < param_1) {
    if ((*pbVar7 | 0x20) == 0x65) {
      pbVar7 = pbVar7 + lVar13;
      iVar6 = iVar6 + 1;
      if (param_1 <= pbVar7) {
        iVar15 = 0;
        bVar2 = false;
        iVar14 = 1;
        goto LAB_0106305c;
      }
      if (*pbVar7 == 0x2b) {
        pbVar7 = pbVar7 + lVar13;
LAB_010632c4:
        iVar14 = 1;
      }
      else {
        if (*pbVar7 != 0x2d) goto LAB_010632c4;
        pbVar7 = pbVar7 + lVar13;
        iVar14 = -1;
      }
      if ((pbVar7 < param_1) && (0xfffffff5 < *pbVar7 - 0x3a)) {
        iVar15 = *pbVar7 - 0x30;
        while ((pbVar7 = pbVar7 + lVar13, pbVar7 < param_1 && (0xfffffff5 < *pbVar7 - 0x3a))) {
          bVar2 = 9999 < iVar15;
          iVar15 = (uint)*pbVar7 + iVar15 * 10 + -0x30;
          if (bVar2) {
            iVar15 = 10000;
          }
        }
        goto LAB_0106328c;
      }
      iVar15 = 0;
      bVar2 = false;
    }
    else {
      iVar15 = 0;
      iVar14 = 1;
LAB_0106328c:
      bVar2 = true;
    }
    while ((pbVar7 < param_1 && ((sqlite3CtypeMap[*pbVar7] & 1) != 0))) {
      pbVar7 = pbVar7 + lVar13;
    }
  }
  else {
LAB_01063050:
    iVar15 = 0;
    iVar14 = 1;
    bVar2 = true;
  }
LAB_0106305c:
  if (lVar9 == 0) goto LAB_010630b8;
  uVar5 = iVar10 + iVar15 * iVar14;
  uVar12 = -uVar5;
  if (-1 < (int)uVar5) {
    uVar12 = uVar5;
  }
  uVar11 = uVar12;
  if (uVar5 == 0) {
LAB_010630d4:
    lVar13 = -lVar9;
    if (bVar3 != 0x2d) {
      lVar13 = lVar9;
    }
    uVar11 = uVar12;
    if (uVar12 == 0) {
      dVar17 = (double)lVar13;
      goto LAB_0106321c;
    }
  }
  else {
    while (-1 < (int)uVar5) {
      if (0xccccccccccccccb < lVar9) goto LAB_010630e8;
      lVar13 = lVar9 * 10;
LAB_01063094:
      lVar9 = lVar13;
      uVar12 = uVar11 - 1;
      bVar1 = (int)uVar11 < 1;
      uVar11 = uVar12;
      if (uVar12 == 0 || bVar1) goto LAB_010630d4;
    }
    lVar13 = lVar9 / 10;
    if (lVar9 % 10 == 0) goto LAB_01063094;
LAB_010630e8:
    lVar13 = -lVar9;
    if (bVar3 != 0x2d) {
      lVar13 = lVar9;
    }
    if (0x133 < uVar11) {
      if (uVar11 < 0x156) {
        uVar12 = uVar11 - 0x134 >> 1;
        lVar9 = 0x10;
        if ((uVar11 & 1) != 0) {
          lVar9 = 0;
        }
        uVar26 = *(undefined8 *)(&UNK_0100c058 + lVar9);
        uVar25 = *(undefined8 *)*(undefined1 (*) [16])(&DAT_0100c050 + lVar9);
        b_00 = *(undefined1 (*) [16])(&DAT_0100c050 + lVar9);
        if (uVar12 != 0) {
          uVar24 = 0x4002400000000000;
          uVar22 = 0;
          uVar23 = 0;
          do {
            a_01._4_4_ = uVar23;
            a_01._0_4_ = uVar22;
            a_01._8_8_ = uVar24;
            b._4_4_ = uVar23;
            b._0_4_ = uVar22;
            b._8_8_ = uVar24;
            auVar20 = (undefined1  [16])__multf3((f128)a_01,(f128)b);
            uVar24 = auVar20._8_8_;
            a._8_8_ = uVar26;
            a._0_8_ = uVar25;
            b_00 = (undefined1  [16])__multf3((f128)a,(f128)auVar20);
            if ((uVar12 & 1) == 0) {
              b_00._8_8_ = uVar26;
              b_00._0_8_ = uVar25;
            }
            uVar26 = b_00._8_8_;
            uVar25 = b_00._0_8_;
            uVar12 = uVar12 >> 1;
            uVar22 = auVar20._0_4_;
            uVar23 = auVar20._4_4_;
          } while (uVar12 != 0);
        }
        fVar21 = __floatditf(lVar13);
        if ((int)uVar5 < 0) {
          fVar21 = __divtf3(fVar21,(f128)b_00);
          fVar18 = __trunctfdf2(fVar21);
          dVar17 = (double)fVar18 / 1e+308;
        }
        else {
          fVar21 = __multf3((f128)b_00,fVar21);
          fVar18 = __trunctfdf2(fVar21);
          dVar17 = (double)fVar18 * 1e+308;
        }
      }
      else if ((int)uVar5 < 0) {
        dVar17 = (double)((ulong)(double)lVar13 ^ (ulong)(double)lVar13 & 0x7ff8000000000000);
      }
      else {
        dVar17 = (double)((float)lVar13 * INFINITY);
      }
      goto LAB_0106321c;
    }
  }
  lVar9 = 0x10;
  if ((uVar11 & 1) != 0) {
    lVar9 = 0;
  }
  uVar11 = uVar11 >> 1;
  uVar26 = *(undefined8 *)(&UNK_0100c058 + lVar9);
  uVar25 = *(undefined8 *)*(undefined1 (*) [16])(&DAT_0100c050 + lVar9);
  auVar20 = *(undefined1 (*) [16])(&DAT_0100c050 + lVar9);
  if (uVar11 != 0) {
    uVar24 = 0x4002400000000000;
    uVar22 = 0;
    uVar23 = 0;
    do {
      a_02._4_4_ = uVar23;
      a_02._0_4_ = uVar22;
      a_02._8_8_ = uVar24;
      auVar19._4_4_ = uVar23;
      auVar19._0_4_ = uVar22;
      auVar19._8_8_ = uVar24;
      auVar19 = (undefined1  [16])__multf3((f128)a_02,(f128)auVar19);
      uVar24 = auVar19._8_8_;
      a_00._8_8_ = uVar26;
      a_00._0_8_ = uVar25;
      auVar20 = (undefined1  [16])__multf3((f128)a_00,(f128)auVar19);
      if ((uVar11 & 1) == 0) {
        auVar20._8_8_ = uVar26;
        auVar20._0_8_ = uVar25;
      }
      uVar26 = auVar20._8_8_;
      uVar25 = auVar20._0_8_;
      uVar11 = uVar11 >> 1;
      uVar22 = auVar19._0_4_;
      uVar23 = auVar19._4_4_;
    } while (uVar11 != 0);
  }
  fVar21 = __floatditf(lVar13);
  if ((int)uVar5 < 0) {
    auVar20 = (undefined1  [16])__divtf3(fVar21,(f128)auVar20);
  }
  else {
    auVar20 = (undefined1  [16])__multf3((f128)auVar20,fVar21);
  }
  dVar17 = (double)__trunctfdf2((f128)auVar20);
  goto LAB_0106321c;
code_r0x01062f68:
  lVar9 = ((ulong)bVar4 & 0xf) + lVar9 * 10;
  pbVar7 = pbVar7 + lVar13;
  if (0xcccccccccccccca < lVar9 && pbVar7 < param_1) {
    do {
      if (*pbVar7 - 0x3a < 0xfffffff6) break;
      pbVar7 = pbVar7 + lVar13;
      iVar10 = iVar10 + 1;
    } while (pbVar7 < param_1);
  }
  iVar16 = iVar16 + 1;
  if (param_1 <= pbVar7) goto LAB_01063050;
  goto LAB_01062f58;
}

