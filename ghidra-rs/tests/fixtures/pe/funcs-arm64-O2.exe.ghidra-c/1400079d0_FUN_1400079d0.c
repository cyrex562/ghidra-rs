
uint FUN_1400079d0(double *param_1,double *param_2,int param_3,uint param_4,longlong param_5)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  short sVar4;
  bool bVar5;
  bool bVar6;
  int iVar7;
  uint uVar8;
  longlong lVar9;
  uint *puVar10;
  uint uVar11;
  double *pdVar12;
  ulonglong uVar13;
  uint uVar14;
  int iVar15;
  uint uVar16;
  ulonglong uVar17;
  double *pdVar18;
  ulonglong uVar19;
  double *pdVar20;
  uint uVar21;
  ulonglong uVar22;
  longlong lVar23;
  ulonglong uVar24;
  int iVar25;
  ulonglong uVar26;
  double dVar27;
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  double dVar30;
  double dVar31;
  double dVar32;
  uint local_2d8 [20];
  double adStack_288 [20];
  double local_1e8 [19];
  double adStack_150 [22];
  
  sVar4 = (short)param_3 + -3;
  iVar25 = (int)sVar4 / 0x18;
  uVar1 = iVar25 + ((int)(short)(sVar4 + (short)iVar25 * -0x18) >> 0xf);
  uVar2 = *(uint *)(&DAT_140025c40 + param_5 * 4);
  uVar26 = (ulonglong)uVar2;
  uVar1 = uVar1 & ((int)uVar1 >> 0x1f ^ 0xffffffffU);
  uVar16 = param_3 + uVar1 * -0x18;
  uVar14 = param_4 - 1;
  uVar13 = (ulonglong)uVar14;
  if (-1 < (int)(uVar2 + uVar14)) {
    uVar14 = uVar1 - uVar14;
    uVar17 = (ulonglong)(uVar2 + param_4);
    pdVar12 = adStack_288;
    do {
      while (-1 < (int)uVar14) {
        uVar24 = (ulonglong)uVar14;
        uVar17 = uVar17 - 1;
        uVar14 = uVar14 + 1;
        *pdVar12 = (double)*(int *)(&DAT_140025c50 + uVar24 * 4);
        pdVar12 = pdVar12 + 1;
        if (uVar17 == 0) goto LAB_140007aa8;
      }
      uVar17 = uVar17 - 1;
      uVar14 = uVar14 + 1;
      *pdVar12 = 0.0;
      pdVar12 = pdVar12 + 1;
    } while (uVar17 != 0);
  }
LAB_140007aa8:
  lVar23 = (longlong)(int)uVar2;
  uVar17 = 0;
  uVar24 = (ulonglong)param_4;
  do {
    dVar27 = 0.0;
    uVar19 = uVar24;
    pdVar12 = param_1;
    uVar22 = uVar13;
    do {
      pdVar18 = adStack_288 + uVar22;
      uVar19 = uVar19 - 1;
      uVar22 = uVar22 - 1;
      dVar27 = dVar27 + *pdVar12 * *pdVar18;
      pdVar12 = pdVar12 + 1;
    } while (uVar19 != 0);
    adStack_150[uVar17 + 1] = dVar27;
    uVar17 = uVar17 + 1;
    uVar13 = uVar13 + 1;
  } while (uVar17 != (uVar2 & ((int)uVar2 >> 0x1f ^ 0xffffffffU)) + 1);
  uVar3 = 0x18 - uVar16;
  uVar14 = uVar3;
  if ((int)(-uVar16 - 0x3e6) <= (int)uVar3) {
    uVar14 = -uVar16 - 0x3e6;
  }
  dVar27 = INFINITY;
  if ((int)uVar16 < 0x418) {
    dVar27 = (double)(((ulonglong)(uVar16 - 0x18) << 0x34) + 0x3ff0000000000000);
  }
  dVar30 = 0.0;
  if (-0x41c < (int)uVar16) {
    dVar30 = (double)((0x10000000000000U >> ((ulonglong)(uVar14 - 1) & 0x3f)) + 1 >> 1 &
                     ((ulonglong)(uVar14 == 0x35) ^ 0xffffffffffffffff));
  }
  uVar14 = uVar16 - 0x18;
  dVar31 = (double)(0x3ff0000000000000 - ((ulonglong)uVar3 << 0x34));
  if ((int)uVar16 < -0x3e6) {
    dVar31 = dVar30;
  }
  if (0x17 < (int)uVar16) {
    dVar31 = dVar27;
  }
  uVar8 = 0x7fffff;
  if (uVar16 - 0x18 != 1) {
    uVar8 = 0x3fffff;
  }
  dVar27 = adStack_150[(ulonglong)uVar2 + 1];
  uVar21 = uVar2;
  do {
    auVar28._8_8_ = 0;
    auVar28._0_8_ = dVar27;
    if (uVar21 != 0) {
      lVar9 = uVar26 << 3;
      puVar10 = local_2d8;
      do {
        dVar27 = auVar28._0_8_;
        dVar30 = (double)(int)(dVar27 * 5.9604644775390625e-08);
        pdVar12 = (double *)((longlong)adStack_150 + lVar9);
        lVar9 = lVar9 + -8;
        auVar28._0_8_ = *pdVar12 + dVar30;
        auVar28._8_8_ = 0;
        *puVar10 = (int)(dVar27 + dVar30 * -16777216.0);
        puVar10 = puVar10 + 1;
      } while (lVar9 != 0);
    }
    auVar28 = FUN_1400081e8(auVar28,uVar16 - 0x18);
    dVar27 = auVar28._0_8_ + (double)(longlong)(auVar28._0_8_ * 0.125) * -8.0;
    uVar21 = (uint)dVar27;
    auVar29._0_8_ = dVar27 - (double)(int)uVar21;
    auVar29._8_8_ = 0;
    iVar25 = (int)uVar26;
    if ((int)uVar16 < 0x19) {
      if (uVar16 == 0x18) {
        iVar7 = (int)local_2d8[uVar26 - 1] >> 0x17;
        goto joined_r0x000140007ccc;
      }
      if (0.5 <= auVar29._0_8_) {
        uVar21 = uVar21 + 1;
        if (iVar25 == 0) {
          auVar29._0_8_ = 1.0 - auVar29._0_8_;
          auVar29._8_8_ = 0;
          iVar7 = 2;
          goto LAB_140007d48;
        }
        iVar7 = 2;
        goto LAB_140007cd4;
      }
      iVar7 = 0;
    }
    else {
      iVar7 = (int)local_2d8[uVar26 - 1] >> (0x30 - uVar16 & 0x1f);
      uVar21 = iVar7 + uVar21;
      uVar11 = local_2d8[uVar26 - 1] - (iVar7 << (ulonglong)(0x30 - uVar16 & 0x1f));
      local_2d8[uVar26 - 1] = uVar11;
      iVar7 = (int)uVar11 >> (0x2f - uVar16 & 0x1f);
joined_r0x000140007ccc:
      if (0 < iVar7) {
        uVar21 = uVar21 + 1;
LAB_140007cd4:
        bVar6 = false;
        puVar10 = local_2d8;
        uVar13 = uVar26;
LAB_140007d00:
        do {
          if (bVar6) {
            iVar15 = 0xffffff;
          }
          else {
            if (*puVar10 == 0) {
              bVar6 = false;
              bVar5 = true;
              uVar13 = uVar13 - 1;
              puVar10 = puVar10 + 1;
              if (uVar13 == 0) break;
              goto LAB_140007d00;
            }
            iVar15 = 0x1000000;
          }
          bVar5 = false;
          *puVar10 = iVar15 - *puVar10;
          bVar6 = true;
          uVar13 = uVar13 - 1;
          puVar10 = puVar10 + 1;
        } while (uVar13 != 0);
        if (0x18 < (int)uVar16) {
          local_2d8[uVar26 - 1] = local_2d8[uVar26 - 1] & uVar8;
        }
        if (iVar7 == 2) {
          auVar29._0_8_ = 1.0 - auVar29._0_8_;
          auVar29._8_8_ = 0;
          if (!bVar5) {
            auVar29._8_8_ = 0;
            auVar29._0_8_ = auVar29._0_8_ - dVar31;
          }
        }
      }
    }
LAB_140007d48:
    if (auVar29._0_8_ != 0.0) {
      auVar28 = FUN_1400081e8(auVar29,uVar3);
      dVar27 = auVar28._0_8_;
      if (16777216.0 <= dVar27) {
        uVar13 = (ulonglong)(iVar25 + 1);
        local_2d8[uVar13] = (int)(dVar27 * 5.9604644775390625e-08);
        local_2d8[uVar26] =
             (int)(dVar27 + (double)(int)(dVar27 * 5.9604644775390625e-08) * -16777216.0);
      }
      else {
        local_2d8[uVar26] = (int)dVar27;
        uVar13 = uVar26;
        uVar16 = uVar14;
      }
      goto LAB_140007ef4;
    }
    lVar9 = lVar23 + -1;
    uVar13 = uVar26;
    if ((int)uVar2 < iVar25) {
      uVar11 = 0;
      do {
        lVar9 = uVar13 - 1;
        uVar13 = uVar13 - 1;
        uVar11 = local_2d8[lVar9] | uVar11;
      } while (lVar23 < (longlong)uVar13);
      lVar9 = lVar23 + -1;
      uVar13 = uVar26;
      uVar17 = uVar26;
      if (uVar11 != 0) break;
    }
    do {
      puVar10 = local_2d8 + lVar9;
      uVar21 = (int)uVar13 + 1;
      uVar13 = (ulonglong)uVar21;
      lVar9 = lVar9 + -1;
    } while (*puVar10 == 0);
    iVar25 = param_4 + iVar25;
    do {
      uVar13 = uVar26 + 1;
      dVar27 = 0.0;
      lVar9 = (longlong)iVar25;
      adStack_288[uVar26 + uVar24] =
           (double)*(int *)(&DAT_140025c50 + uVar13 * 4 + (longlong)(int)uVar1 * 4);
      uVar17 = uVar24;
      pdVar12 = param_1;
      do {
        pdVar18 = adStack_288 + lVar9;
        uVar17 = uVar17 - 1;
        lVar9 = lVar9 + -1;
        dVar27 = dVar27 + *pdVar12 * *pdVar18;
        pdVar12 = pdVar12 + 1;
      } while (uVar17 != 0);
      iVar25 = iVar25 + 1;
      adStack_150[uVar26 + 2] = dVar27;
      uVar26 = uVar13;
    } while (uVar13 < (ulonglong)(longlong)(int)uVar21);
    uVar26 = (ulonglong)uVar21;
    dVar27 = adStack_150[uVar26 + 1];
  } while( true );
  do {
    uVar17 = uVar17 - 1;
    uVar14 = uVar14 - 0x18;
    uVar26 = (ulonglong)((int)uVar26 - 1);
    uVar13 = uVar26;
    uVar16 = uVar14;
  } while (local_2d8[uVar17 & 0xffffffff] == 0);
LAB_140007ef4:
  if ((int)uVar16 < 0) {
    uVar14 = -uVar16;
    if (uVar16 < 0xfffffc02) {
      dVar27 = 0.0;
      if (uVar16 < 0xfffffbcd) goto LAB_140007f78;
      if ((int)(-uVar16 - 0x3fe) <= (int)uVar14) {
        uVar14 = -uVar16 - 0x3fe;
      }
      dVar27 = (double)((0x10000000000000U >> ((ulonglong)(uVar14 - 1) & 0x3f)) + 1 >> 1 &
                       ((ulonglong)(uVar14 == 0x35) ^ 0xffffffffffffffff));
    }
    else {
      dVar27 = (double)(0x3ff0000000000000 - ((ulonglong)uVar14 << 0x34));
    }
  }
  else {
    dVar27 = INFINITY;
    if (uVar16 < 0x400) {
      dVar27 = (double)(((ulonglong)uVar16 << 0x34) + 0x3ff0000000000000);
    }
  }
LAB_140007f78:
  iVar25 = (int)uVar13;
  if (-1 < iVar25) {
    uVar26 = uVar13;
    do {
      dVar30 = dVar27 * (double)(int)local_2d8[uVar26];
      dVar27 = dVar27 * 5.9604644775390625e-08;
      adStack_150[uVar26 + 1] = dVar30;
      bVar6 = uVar26 != 0;
      uVar26 = uVar26 - 1;
    } while (bVar6);
    pdVar12 = adStack_150 + uVar13 + 1;
    uVar26 = uVar13;
    do {
      dVar27 = 0.0;
      uVar1 = iVar25 - (int)uVar26;
      uVar14 = uVar2;
      if ((int)uVar1 <= (int)uVar2) {
        uVar14 = uVar1;
      }
      if (-1 < (int)uVar14) {
        uVar17 = (ulonglong)(uVar14 + 1);
        pdVar18 = (double *)&DAT_140026718;
        pdVar20 = pdVar12;
        dVar27 = 0.0;
        do {
          uVar17 = uVar17 - 1;
          dVar27 = dVar27 + *pdVar18 * *pdVar20;
          pdVar18 = pdVar18 + 1;
          pdVar20 = pdVar20 + 1;
        } while (uVar17 != 0);
      }
      pdVar12 = pdVar12 + -1;
      local_1e8[uVar1] = dVar27;
      bVar6 = 0 < (longlong)uVar26;
      uVar26 = uVar26 - 1;
    } while (bVar6);
  }
  if (param_5 - 1U < 2) {
    dVar27 = 0.0;
    if (-1 < iVar25) {
      lVar23 = uVar13 << 3;
      do {
        bVar6 = lVar23 != 0;
        dVar27 = dVar27 + *(double *)((longlong)local_1e8 + lVar23);
        lVar23 = lVar23 + -8;
      } while (bVar6);
    }
    dVar30 = dVar27;
    if (iVar7 != 0) {
      dVar30 = -dVar27;
    }
    local_1e8[0] = local_1e8[0] - dVar27;
    *param_2 = dVar30;
    if (0 < iVar25) {
      pdVar12 = local_1e8;
      lVar23 = (ulonglong)(iVar25 + 1) - 1;
      do {
        pdVar12 = pdVar12 + 1;
        lVar23 = lVar23 + -1;
        local_1e8[0] = local_1e8[0] + *pdVar12;
      } while (lVar23 != 0);
    }
    if (iVar7 != 0) {
      local_1e8[0] = -local_1e8[0];
    }
    param_2[1] = local_1e8[0];
  }
  else {
    dVar27 = 0.0;
    if (param_5 == 0) {
      if (-1 < iVar25) {
        lVar23 = uVar13 << 3;
        do {
          bVar6 = lVar23 != 0;
          dVar27 = dVar27 + *(double *)((longlong)local_1e8 + lVar23);
          lVar23 = lVar23 + -8;
        } while (bVar6);
      }
      if (iVar7 != 0) {
        dVar27 = -dVar27;
      }
      *param_2 = dVar27;
    }
    else {
      if (0 < iVar25) {
        uVar26 = uVar13 + 1;
        dVar30 = local_1e8[uVar13];
        pdVar12 = local_1e8 + uVar13;
        do {
          pdVar18 = pdVar12 + -1;
          dVar31 = *pdVar18;
          uVar26 = uVar26 - 1;
          dVar32 = dVar31 + dVar30;
          *pdVar18 = dVar32;
          *pdVar12 = dVar30 + (dVar31 - dVar32);
          dVar30 = dVar32;
          pdVar12 = pdVar18;
        } while (1 < uVar26);
        if (iVar25 != 1) {
          uVar26 = uVar13 + 1;
          pdVar12 = local_1e8 + uVar13;
          dVar27 = local_1e8[uVar13];
          do {
            pdVar18 = pdVar12 + -1;
            dVar30 = *pdVar18;
            uVar26 = uVar26 - 1;
            dVar31 = dVar30 + dVar27;
            *pdVar18 = dVar31;
            *pdVar12 = dVar27 + (dVar30 - dVar31);
            pdVar12 = pdVar18;
            dVar27 = dVar31;
          } while (2 < uVar26);
          dVar27 = 0.0;
          uVar26 = uVar13 + 1;
          pdVar12 = local_1e8 + uVar13;
          do {
            uVar26 = uVar26 - 1;
            dVar27 = dVar27 + *pdVar12;
            pdVar12 = pdVar12 + -1;
          } while (2 < uVar26);
        }
      }
      if (iVar7 != 0) {
        local_1e8[0] = -local_1e8[0];
        dVar27 = -dVar27;
        local_1e8[1] = -local_1e8[1];
      }
      *param_2 = local_1e8[0];
      param_2[1] = local_1e8[1];
      param_2[2] = dVar27;
    }
  }
  return uVar21 & 7;
}

