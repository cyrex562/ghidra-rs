
int rem_pio2_large(__const_f64 param_1,__f64 param_2,int param_3,int param_4,ulong64 param_5)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  short sVar4;
  bool bVar5;
  bool bVar6;
  int iVar7;
  double *pdVar8;
  uint uVar9;
  ulonglong uVar10;
  uint uVar11;
  longlong lVar12;
  uint *puVar13;
  uint uVar14;
  double *pdVar15;
  ulonglong uVar16;
  uint uVar17;
  int iVar18;
  uint uVar19;
  ulonglong uVar20;
  double *pdVar21;
  ulonglong uVar22;
  double *pdVar23;
  uint uVar24;
  ulonglong uVar25;
  longlong lVar26;
  ulonglong uVar27;
  int iVar28;
  ulonglong uVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  double dVar33;
  uint local_2d8 [20];
  double adStack_288 [20];
  double local_1e8 [19];
  double adStack_150 [22];
  
  pdVar8 = (double *)param_1.len;
  uVar10 = (ulonglong)(uint)param_3;
  sVar4 = (short)param_2.ptr + -3;
  uVar9 = (uint)param_2.len;
  iVar28 = (int)sVar4 / 0x18;
  uVar1 = iVar28 + ((int)(short)(sVar4 + (short)iVar28 * -0x18) >> 0xf);
  uVar2 = *(uint *)(&DAT_140025cc0 + uVar10 * 4);
  uVar29 = (ulonglong)uVar2;
  uVar1 = uVar1 & ((int)uVar1 >> 0x1f ^ 0xffffffffU);
  uVar19 = (int)param_2.ptr + uVar1 * -0x18;
  uVar17 = uVar9 - 1;
  uVar16 = (ulonglong)uVar17;
  if (-1 < (int)(uVar2 + uVar17)) {
    uVar17 = uVar1 - uVar17;
    uVar20 = (ulonglong)(uVar2 + uVar9);
    pdVar15 = adStack_288;
    do {
      while (-1 < (int)uVar17) {
        uVar27 = (ulonglong)uVar17;
        uVar20 = uVar20 - 1;
        uVar17 = uVar17 + 1;
        *pdVar15 = (double)*(int *)(&DAT_140025cd0 + uVar27 * 4);
        pdVar15 = pdVar15 + 1;
        if (uVar20 == 0) goto LAB_140008418;
      }
      uVar20 = uVar20 - 1;
      uVar17 = uVar17 + 1;
      *pdVar15 = 0.0;
      pdVar15 = pdVar15 + 1;
    } while (uVar20 != 0);
  }
LAB_140008418:
  lVar26 = (longlong)(int)uVar2;
  uVar20 = 0;
  uVar27 = (ulonglong)uVar9;
  do {
    dVar30 = 0.0;
    uVar22 = uVar27;
    pdVar15 = param_1.ptr;
    uVar25 = uVar16;
    do {
      pdVar21 = adStack_288 + uVar25;
      uVar22 = uVar22 - 1;
      uVar25 = uVar25 - 1;
      dVar30 = dVar30 + *pdVar15 * *pdVar21;
      pdVar15 = pdVar15 + 1;
    } while (uVar22 != 0);
    adStack_150[uVar20 + 1] = dVar30;
    uVar20 = uVar20 + 1;
    uVar16 = uVar16 + 1;
  } while (uVar20 != (uVar2 & ((int)uVar2 >> 0x1f ^ 0xffffffffU)) + 1);
  uVar3 = 0x18 - uVar19;
  uVar17 = uVar3;
  if ((int)(-uVar19 - 0x3e6) <= (int)uVar3) {
    uVar17 = -uVar19 - 0x3e6;
  }
  dVar30 = INFINITY;
  if ((int)uVar19 < 0x418) {
    dVar30 = (double)(((ulonglong)(uVar19 - 0x18) << 0x34) + 0x3ff0000000000000);
  }
  dVar31 = 0.0;
  if (-0x41c < (int)uVar19) {
    dVar31 = (double)((0x10000000000000U >> ((ulonglong)(uVar17 - 1) & 0x3f)) + 1 >> 1 &
                     ((ulonglong)(uVar17 == 0x35) ^ 0xffffffffffffffff));
  }
  uVar17 = uVar19 - 0x18;
  dVar32 = (double)(0x3ff0000000000000 - ((ulonglong)uVar3 << 0x34));
  if ((int)uVar19 < -0x3e6) {
    dVar32 = dVar31;
  }
  if (0x17 < (int)uVar19) {
    dVar32 = dVar30;
  }
  uVar11 = 0x7fffff;
  if (uVar19 - 0x18 != 1) {
    uVar11 = 0x3fffff;
  }
  dVar30 = adStack_150[(ulonglong)uVar2 + 1];
  uVar24 = uVar2;
  do {
    if (uVar24 != 0) {
      lVar12 = uVar29 << 3;
      puVar13 = local_2d8;
      do {
        dVar31 = dVar30 + (double)(int)(dVar30 * 5.9604644775390625e-08) * -16777216.0;
        pdVar15 = (double *)((longlong)adStack_150 + lVar12);
        lVar12 = lVar12 + -8;
        dVar30 = *pdVar15 + (double)(int)(dVar30 * 5.9604644775390625e-08);
        *puVar13 = (int)dVar31;
        puVar13 = puVar13 + 1;
      } while (lVar12 != 0);
    }
    dVar30 = ldexp__func_35(dVar30,uVar19 - 0x18);
    dVar30 = dVar30 + (double)(longlong)(dVar30 * 0.125) * -8.0;
    uVar24 = (uint)dVar30;
    dVar30 = dVar30 - (double)(int)uVar24;
    iVar28 = (int)uVar29;
    if ((int)uVar19 < 0x19) {
      if (uVar19 == 0x18) {
        iVar7 = (int)local_2d8[uVar29 - 1] >> 0x17;
        goto joined_r0x00014000863c;
      }
      if (0.5 <= dVar30) {
        uVar24 = uVar24 + 1;
        if (iVar28 == 0) {
          dVar30 = 1.0 - dVar30;
          iVar7 = 2;
          goto LAB_1400086b8;
        }
        iVar7 = 2;
        goto LAB_140008644;
      }
      iVar7 = 0;
    }
    else {
      iVar7 = (int)local_2d8[uVar29 - 1] >> (0x30 - uVar19 & 0x1f);
      uVar24 = iVar7 + uVar24;
      uVar14 = local_2d8[uVar29 - 1] - (iVar7 << (ulonglong)(0x30 - uVar19 & 0x1f));
      local_2d8[uVar29 - 1] = uVar14;
      iVar7 = (int)uVar14 >> (0x2f - uVar19 & 0x1f);
joined_r0x00014000863c:
      if (0 < iVar7) {
        uVar24 = uVar24 + 1;
LAB_140008644:
        bVar6 = false;
        puVar13 = local_2d8;
        uVar16 = uVar29;
LAB_140008670:
        do {
          if (bVar6) {
            iVar18 = 0xffffff;
          }
          else {
            if (*puVar13 == 0) {
              bVar6 = false;
              bVar5 = true;
              uVar16 = uVar16 - 1;
              puVar13 = puVar13 + 1;
              if (uVar16 == 0) break;
              goto LAB_140008670;
            }
            iVar18 = 0x1000000;
          }
          bVar5 = false;
          *puVar13 = iVar18 - *puVar13;
          bVar6 = true;
          uVar16 = uVar16 - 1;
          puVar13 = puVar13 + 1;
        } while (uVar16 != 0);
        if (0x18 < (int)uVar19) {
          local_2d8[uVar29 - 1] = local_2d8[uVar29 - 1] & uVar11;
        }
        if (iVar7 == 2) {
          dVar30 = 1.0 - dVar30;
          if (!bVar5) {
            dVar30 = dVar30 - dVar32;
          }
        }
      }
    }
LAB_1400086b8:
    if (dVar30 != 0.0) {
      dVar30 = ldexp__func_35(dVar30,uVar3);
      if (16777216.0 <= dVar30) {
        uVar16 = (ulonglong)(iVar28 + 1);
        local_2d8[uVar16] = (int)(dVar30 * 5.9604644775390625e-08);
        local_2d8[uVar29] =
             (int)(dVar30 + (double)(int)(dVar30 * 5.9604644775390625e-08) * -16777216.0);
      }
      else {
        local_2d8[uVar29] = (int)dVar30;
        uVar16 = uVar29;
        uVar19 = uVar17;
      }
      goto LAB_140008864;
    }
    lVar12 = lVar26 + -1;
    uVar16 = uVar29;
    if ((int)uVar2 < iVar28) {
      uVar14 = 0;
      do {
        lVar12 = uVar16 - 1;
        uVar16 = uVar16 - 1;
        uVar14 = local_2d8[lVar12] | uVar14;
      } while (lVar26 < (longlong)uVar16);
      lVar12 = lVar26 + -1;
      uVar16 = uVar29;
      uVar20 = uVar29;
      if (uVar14 != 0) break;
    }
    do {
      puVar13 = local_2d8 + lVar12;
      uVar24 = (int)uVar16 + 1;
      uVar16 = (ulonglong)uVar24;
      lVar12 = lVar12 + -1;
    } while (*puVar13 == 0);
    iVar28 = uVar9 + iVar28;
    do {
      uVar16 = uVar29 + 1;
      dVar30 = 0.0;
      lVar12 = (longlong)iVar28;
      adStack_288[uVar29 + uVar27] =
           (double)*(int *)(&DAT_140025cd0 + uVar16 * 4 + (longlong)(int)uVar1 * 4);
      uVar20 = uVar27;
      pdVar15 = param_1.ptr;
      do {
        pdVar21 = adStack_288 + lVar12;
        uVar20 = uVar20 - 1;
        lVar12 = lVar12 + -1;
        dVar30 = dVar30 + *pdVar15 * *pdVar21;
        pdVar15 = pdVar15 + 1;
      } while (uVar20 != 0);
      iVar28 = iVar28 + 1;
      adStack_150[uVar29 + 2] = dVar30;
      uVar29 = uVar16;
    } while (uVar16 < (ulonglong)(longlong)(int)uVar24);
    uVar29 = (ulonglong)uVar24;
    dVar30 = adStack_150[uVar29 + 1];
  } while( true );
  do {
    uVar20 = uVar20 - 1;
    uVar17 = uVar17 - 0x18;
    uVar29 = (ulonglong)((int)uVar29 - 1);
    uVar16 = uVar29;
    uVar19 = uVar17;
  } while (local_2d8[uVar20 & 0xffffffff] == 0);
LAB_140008864:
  if ((int)uVar19 < 0) {
    uVar17 = -uVar19;
    if (uVar19 < 0xfffffc02) {
      dVar30 = 0.0;
      if (uVar19 < 0xfffffbcd) goto LAB_1400088e8;
      if ((int)(-uVar19 - 0x3fe) <= (int)uVar17) {
        uVar17 = -uVar19 - 0x3fe;
      }
      dVar30 = (double)((0x10000000000000U >> ((ulonglong)(uVar17 - 1) & 0x3f)) + 1 >> 1 &
                       ((ulonglong)(uVar17 == 0x35) ^ 0xffffffffffffffff));
    }
    else {
      dVar30 = (double)(0x3ff0000000000000 - ((ulonglong)uVar17 << 0x34));
    }
  }
  else {
    dVar30 = INFINITY;
    if (uVar19 < 0x400) {
      dVar30 = (double)(((ulonglong)uVar19 << 0x34) + 0x3ff0000000000000);
    }
  }
LAB_1400088e8:
  iVar28 = (int)uVar16;
  if (-1 < iVar28) {
    uVar29 = uVar16;
    do {
      dVar31 = dVar30 * (double)(int)local_2d8[uVar29];
      dVar30 = dVar30 * 5.9604644775390625e-08;
      adStack_150[uVar29 + 1] = dVar31;
      bVar6 = uVar29 != 0;
      uVar29 = uVar29 - 1;
    } while (bVar6);
    pdVar15 = adStack_150 + uVar16 + 1;
    uVar29 = uVar16;
    do {
      dVar30 = 0.0;
      uVar1 = iVar28 - (int)uVar29;
      uVar17 = uVar2;
      if ((int)uVar1 <= (int)uVar2) {
        uVar17 = uVar1;
      }
      if (-1 < (int)uVar17) {
        uVar20 = (ulonglong)(uVar17 + 1);
        pdVar21 = (double *)&DAT_140026798;
        pdVar23 = pdVar15;
        do {
          uVar20 = uVar20 - 1;
          dVar30 = dVar30 + *pdVar21 * *pdVar23;
          pdVar21 = pdVar21 + 1;
          pdVar23 = pdVar23 + 1;
        } while (uVar20 != 0);
      }
      pdVar15 = pdVar15 + -1;
      local_1e8[uVar1] = dVar30;
      bVar6 = 0 < (longlong)uVar29;
      uVar29 = uVar29 - 1;
    } while (bVar6);
  }
  if (uVar10 - 1 < 2) {
    dVar30 = 0.0;
    if (-1 < iVar28) {
      lVar26 = uVar16 << 3;
      do {
        bVar6 = lVar26 != 0;
        dVar30 = dVar30 + *(double *)((longlong)local_1e8 + lVar26);
        lVar26 = lVar26 + -8;
      } while (bVar6);
    }
    dVar31 = dVar30;
    if (iVar7 != 0) {
      dVar31 = -dVar30;
    }
    local_1e8[0] = local_1e8[0] - dVar30;
    *pdVar8 = dVar31;
    if (0 < iVar28) {
      pdVar15 = local_1e8;
      lVar26 = (ulonglong)(iVar28 + 1) - 1;
      do {
        pdVar15 = pdVar15 + 1;
        lVar26 = lVar26 + -1;
        local_1e8[0] = local_1e8[0] + *pdVar15;
      } while (lVar26 != 0);
    }
    if (iVar7 != 0) {
      local_1e8[0] = -local_1e8[0];
    }
    pdVar8[1] = local_1e8[0];
  }
  else {
    dVar30 = 0.0;
    if (uVar10 == 0) {
      if (-1 < iVar28) {
        lVar26 = uVar16 << 3;
        do {
          bVar6 = lVar26 != 0;
          dVar30 = dVar30 + *(double *)((longlong)local_1e8 + lVar26);
          lVar26 = lVar26 + -8;
        } while (bVar6);
      }
      if (iVar7 != 0) {
        dVar30 = -dVar30;
      }
      *pdVar8 = dVar30;
    }
    else {
      if (0 < iVar28) {
        uVar29 = uVar16 + 1;
        dVar31 = local_1e8[uVar16];
        pdVar15 = local_1e8 + uVar16;
        do {
          pdVar21 = pdVar15 + -1;
          dVar32 = *pdVar21;
          uVar29 = uVar29 - 1;
          dVar33 = dVar32 + dVar31;
          *pdVar21 = dVar33;
          *pdVar15 = dVar31 + (dVar32 - dVar33);
          dVar31 = dVar33;
          pdVar15 = pdVar21;
        } while (1 < uVar29);
        if (iVar28 != 1) {
          uVar29 = uVar16 + 1;
          dVar30 = local_1e8[uVar16];
          pdVar15 = local_1e8 + uVar16;
          do {
            pdVar21 = pdVar15 + -1;
            dVar31 = *pdVar21;
            uVar29 = uVar29 - 1;
            dVar32 = dVar31 + dVar30;
            *pdVar21 = dVar32;
            *pdVar15 = dVar30 + (dVar31 - dVar32);
            dVar30 = dVar32;
            pdVar15 = pdVar21;
          } while (2 < uVar29);
          dVar30 = 0.0;
          uVar29 = uVar16 + 1;
          pdVar15 = local_1e8 + uVar16;
          do {
            uVar29 = uVar29 - 1;
            dVar30 = dVar30 + *pdVar15;
            pdVar15 = pdVar15 + -1;
          } while (2 < uVar29);
        }
      }
      if (iVar7 != 0) {
        local_1e8[0] = -local_1e8[0];
        dVar30 = -dVar30;
        local_1e8[1] = -local_1e8[1];
      }
      *pdVar8 = local_1e8[0];
      pdVar8[1] = local_1e8[1];
      pdVar8[2] = dVar30;
    }
  }
  return uVar24 & 7;
}

