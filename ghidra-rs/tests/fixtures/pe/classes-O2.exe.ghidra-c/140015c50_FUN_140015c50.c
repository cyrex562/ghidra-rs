
/* WARNING: Removing unreachable block (ram,0x000140016317) */
/* WARNING: Type propagation algorithm not settling */

uint FUN_140015c50(longlong param_1,undefined1 (*param_2) [16],undefined8 param_3,ulonglong param_4,
                  longlong param_5)

{
  bool bVar1;
  undefined1 auVar2 [16];
  bool bVar3;
  undefined *puVar4;
  int iVar5;
  int iVar6;
  undefined *puVar7;
  uint uVar8;
  ulonglong uVar9;
  undefined *puVar10;
  undefined1 *puVar11;
  longlong lVar12;
  double *pdVar13;
  double *pdVar14;
  int iVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  longlong lVar18;
  longlong lVar19;
  uint uVar20;
  double *pdVar21;
  undefined *puVar22;
  uint uVar23;
  ulonglong uVar24;
  uint uVar25;
  double *pdVar26;
  uint uVar27;
  ulonglong uVar28;
  double dVar29;
  double dVar30;
  double dVar31;
  double dVar32;
  double adStack_3a8 [23];
  double adStack_2f0 [3];
  undefined1 auStack_2d8 [112];
  double adStack_268 [3];
  longlong local_250;
  double local_248;
  double local_240;
  ulonglong local_238;
  double local_230;
  undefined8 local_228;
  uint auStack_1b0 [8];
  uint auStack_190 [20];
  longlong local_140;
  undefined1 (*local_138) [16];
  uint local_12c;
  double *local_128;
  ulonglong local_120;
  ulonglong local_118;
  int local_10c;
  uint local_108;
  uint local_104;
  longlong local_100;
  ulonglong local_f8;
  ulonglong local_f0;
  
  iVar6 = (int)param_3;
  local_138 = param_2;
  local_100 = param_1;
  uVar20 = *(uint *)(&DAT_140059ac0 + param_5 * 4);
  iVar5 = (int)(short)((short)param_3 + -3) / 0x18;
  uVar25 = ((int)(short)((short)iVar5 * -0x18 + (short)param_3 + -3) >> 0xf) + iVar5;
  uVar9 = 0;
  if ((short)uVar25 < 1) {
    uVar25 = 0;
  }
  uVar8 = (uint)param_4;
  uVar23 = uVar8 - 1;
  uVar25 = uVar25 & 0xffff;
  local_128 = (double *)(ulonglong)uVar25;
  local_f0 = (ulonglong)uVar20;
  pdVar14 = local_128;
  local_f8._0_4_ = iVar6;
  if ((int)(uVar20 + uVar23) < 0) goto LAB_140015e1d;
  uVar27 = uVar25 - uVar23;
  uVar20 = uVar20 + uVar8;
  if (uVar20 == 1) {
    uVar16 = 0;
    if ((int)uVar27 < 0) goto LAB_140015e13;
LAB_140015d67:
    dVar29 = (double)*(int *)(&DAT_140059ad0 + (ulonglong)uVar27 * 4);
  }
  else {
    uVar16 = 0;
    local_f8 = param_3;
    do {
      dVar30 = 0.0;
      dVar29 = 0.0;
      iVar5 = (int)(uVar27 + uVar16);
      if (-1 < iVar5) {
        dVar29 = (double)*(int *)(&DAT_140059ad0 + (uVar27 + uVar16 & 0xffffffff) * 4);
      }
      adStack_3a8[uVar16 + 3] = dVar29;
      if (-2 < iVar5) {
        dVar30 = (double)*(int *)(&DAT_140059ad4 + uVar16 * 4 + (longlong)(int)uVar27 * 4);
      }
      adStack_3a8[uVar16 + 4] = dVar30;
      uVar16 = uVar16 + 2;
    } while ((uVar20 & 0xfffffffe) != uVar16);
    pdVar14 = local_128;
    if ((uVar20 & 1) == 0) goto LAB_140015e1d;
    uVar27 = uVar27 + (int)uVar16;
    if (-1 < (int)uVar27) goto LAB_140015d67;
LAB_140015e13:
    dVar29 = 0.0;
  }
  adStack_3a8[uVar16 + 3] = dVar29;
  pdVar14 = local_128;
LAB_140015e1d:
  lVar12 = local_100;
  iVar15 = (int)local_f0;
  local_f8 = (ulonglong)((int)local_f8 + uVar25 * -0x18);
  uVar20 = (iVar6 + uVar25 * -0x18) - 0x18;
  local_140 = (longlong)iVar15;
  iVar5 = 0;
  if (0 < iVar15) {
    iVar5 = iVar15;
  }
  pdVar13 = (double *)(local_100 + 0x18);
  pdVar26 = adStack_3a8 + (ulonglong)uVar23 + 3;
  do {
    dVar29 = 0.0;
    lVar18 = 0;
    if (uVar8 < 4) {
LAB_140015f13:
      lVar19 = -lVar18;
      uVar16 = 0;
      do {
        dVar29 = dVar29 + *(double *)(lVar12 + lVar18 * 8 + uVar16 * 8) * pdVar26[lVar19];
        uVar16 = uVar16 + 1;
        lVar19 = lVar19 + -1;
      } while ((uVar8 & 3) != uVar16);
    }
    else {
      pdVar21 = pdVar13;
      do {
        dVar29 = *pdVar21 * pdVar26[lVar18 + -3] +
                 pdVar21[-1] * pdVar26[lVar18 + -2] +
                 pdVar21[-2] * pdVar26[lVar18 + -1] + pdVar21[-3] * pdVar26[lVar18] + dVar29;
        pdVar21 = pdVar21 + 4;
        lVar18 = lVar18 + -4;
      } while (-lVar18 != (ulonglong)(uVar8 & 0xfffffffc));
      if ((ulonglong)(uVar8 & 3) != 0) {
        lVar18 = -lVar18;
        goto LAB_140015f13;
      }
    }
    adStack_2f0[uVar9] = dVar29;
    uVar9 = uVar9 + 1;
    pdVar26 = pdVar26 + 1;
  } while (uVar9 != iVar5 + 1);
  iVar5 = (int)local_f8;
  uVar25 = 0x18 - iVar5;
  local_104 = iVar5 + 0x3e6U;
  if (iVar5 < -0x3e6) {
    dVar29 = 0.0;
  }
  else {
    dVar29 = (double)(0x3ff0000000000000 - ((ulonglong)uVar25 << 0x34));
  }
  local_10c = 0x30 - iVar5;
  local_108 = 0x2f - iVar5;
  uVar23 = -(iVar5 + 0x3e6U);
  local_238 = (ulonglong)uVar25;
  if ((int)uVar25 < (int)uVar23) {
    uVar23 = uVar25;
  }
  local_248 = (double)((0x10000000000000U >> ((char)uVar23 - 1U & 0x3f)) + 1 >> 1 &
                      ~(ulonglong)(uVar23 == 0x35));
  local_120 = (ulonglong)uVar20;
  local_240 = (double)(((ulonglong)uVar20 << 0x34) + 0x3ff0000000000000);
  puVar10 = &DAT_140059ad0;
  local_12c = (uint)(uVar20 == 1) << 0x16 | 0x3fffff;
  local_250 = local_140 + -1;
  local_128 = (double *)(local_100 + 0x18);
  local_118 = param_4;
  uVar9 = local_f0;
  do {
    uVar20 = (uint)uVar9;
    puVar22 = (undefined *)(uVar9 & 0xffffffff);
    dVar30 = adStack_2f0[(longlong)puVar22];
    if (uVar20 != 0) {
      if (uVar20 == 1) {
        puVar7 = (undefined *)0x0;
        puVar10 = puVar22;
      }
      else {
        puVar10 = (undefined *)(ulonglong)(uVar20 & 0xfffffffe);
        pdVar13 = adStack_3a8 + (longlong)(puVar22 + 0x13 + 3);
        puVar7 = (undefined *)0x0;
        do {
          dVar32 = *pdVar13 + (double)(int)(dVar30 * 5.9604644775390625e-08);
          dVar31 = (double)(int)(dVar32 * 5.9604644775390625e-08);
          auStack_1b0[(longlong)(puVar7 + 8)] =
               (int)(dVar30 - (double)(int)(dVar30 * 5.9604644775390625e-08) * 16777216.0);
          dVar30 = pdVar13[-1] + dVar31;
          auStack_1b0[(longlong)(puVar7 + 9)] = (int)(dVar32 - dVar31 * 16777216.0);
          puVar7 = puVar7 + 2;
          pdVar13 = pdVar13 + -2;
        } while (puVar10 != puVar7);
        if ((uVar9 & 1) == 0) goto LAB_140016198;
        puVar10 = puVar22 + -(longlong)puVar7;
      }
      auStack_1b0[(longlong)(puVar7 + 8)] =
           (int)((double)(int)(dVar30 * 5.9604644775390625e-08) * -16777216.0 + dVar30);
    }
LAB_140016198:
    iVar5 = (int)local_120;
    dVar30 = FUN_140016d60(puVar10,local_120 & 0xffffffff);
    dVar31 = FUN_140022dd0(dVar30 * 0.125);
    dVar30 = dVar31 * -8.0 + dVar30;
    uVar25 = (uint)dVar30;
    dVar30 = dVar30 - (double)(int)dVar30;
    if ((int)local_f8 < 0x19) {
      uVar23 = (uint)local_118;
      if (iVar5 == 0) {
        iVar5 = (int)auStack_1b0[(longlong)(puVar22 + 7)] >> 0x17;
        if (0 < iVar5) goto LAB_14001627b;
      }
      else {
        iVar5 = 0;
        if (0.5 <= dVar30) {
          uVar25 = uVar25 + 1;
          iVar5 = 2;
          if (uVar20 != 0) goto joined_r0x000140016253;
          dVar31 = 1.0;
          goto LAB_1400163ef;
        }
      }
    }
    else {
      iVar5 = (int)auStack_1b0[(longlong)(puVar22 + 7)] >> ((byte)local_10c & 0x1f);
      uVar25 = uVar25 + iVar5;
      uVar23 = auStack_1b0[(longlong)(puVar22 + 7)] - (iVar5 << ((byte)local_10c & 0x1f));
      auStack_1b0[(longlong)(puVar22 + 7)] = uVar23;
      puVar10 = (undefined *)(ulonglong)local_108;
      iVar5 = (int)uVar23 >> ((byte)local_108 & 0x1f);
      uVar23 = (uint)local_118;
      if (iVar5 < 1) goto LAB_1400163f7;
LAB_14001627b:
      uVar25 = uVar25 + 1;
joined_r0x000140016253:
      if (uVar20 == 1) {
        puVar7 = (undefined *)0x0;
        bVar1 = false;
LAB_140016380:
        uVar27 = auStack_1b0[(longlong)(puVar7 + 8)];
        puVar10 = (undefined *)(ulonglong)uVar27;
        iVar15 = 0xffffff;
        iVar6 = (int)local_f8;
        if ((bVar1) || (iVar15 = 0x1000000, uVar27 != 0)) {
          auStack_1b0[(longlong)(puVar7 + 8)] = iVar15 - uVar27;
          bVar3 = false;
        }
        else {
          bVar3 = true;
        }
      }
      else {
        puVar10 = (undefined *)(ulonglong)(uVar20 & 0xfffffffe);
        bVar1 = false;
        puVar4 = (undefined *)0x0;
        do {
          while( true ) {
            puVar7 = puVar4;
            iVar6 = 0xffffff;
            if ((!bVar1) && (iVar6 = 0x1000000, auStack_1b0[(longlong)(puVar7 + 8)] == 0)) break;
            auStack_1b0[(longlong)(puVar7 + 8)] = iVar6 - auStack_1b0[(longlong)(puVar7 + 8)];
            uVar27 = auStack_1b0[(longlong)(puVar7 + 9)];
            iVar6 = 0xffffff;
LAB_140016290:
            auStack_1b0[(longlong)(puVar7 + 9)] = iVar6 - uVar27;
            bVar1 = true;
            bVar3 = false;
            puVar4 = puVar7 + 2;
            if (puVar10 == puVar7 + 2) goto LAB_140016320;
          }
          uVar27 = auStack_1b0[(longlong)(puVar7 + 9)];
          iVar6 = 0x1000000;
          if (uVar27 != 0) goto LAB_140016290;
          bVar1 = false;
          bVar3 = true;
          puVar4 = puVar7 + 2;
        } while (puVar10 != puVar7 + 2);
LAB_140016320:
        puVar7 = puVar7 + 2;
        if ((uVar9 & 1) != 0) goto LAB_140016380;
        iVar6 = (int)local_f8;
      }
      if (0x18 < iVar6) {
        puVar10 = (undefined *)(ulonglong)local_12c;
        auStack_1b0[(longlong)(puVar22 + 7)] = auStack_1b0[(longlong)(puVar22 + 7)] & local_12c;
      }
      if (iVar5 == 2) {
        dVar31 = 1.0 - dVar30;
        if (!bVar3) {
          if (iVar6 < 0x18) {
            dVar30 = dVar29;
            if (0xffffffca < local_104) {
              dVar30 = local_248;
            }
          }
          else {
            dVar30 = INFINITY;
            if (iVar6 < 0x418) {
              dVar30 = local_240;
            }
          }
LAB_1400163ef:
          dVar31 = dVar31 - dVar30;
        }
        iVar5 = 2;
        dVar30 = dVar31;
      }
    }
LAB_1400163f7:
    lVar12 = local_100;
    if ((dVar30 != 0.0) || (NAN(dVar30))) {
      dVar29 = FUN_140016d60(puVar10,local_238);
      if (16777216.0 <= dVar29) {
        auStack_1b0[(longlong)(puVar22 + 8)] =
             (int)((double)(int)(dVar29 * 5.9604644775390625e-08) * -16777216.0 + dVar29);
        uVar9 = (ulonglong)(uVar20 + 1);
        auStack_1b0[(longlong)(puVar22 + 9)] = (int)(dVar29 * 5.9604644775390625e-08);
        local_120 = local_f8 & 0xffffffff;
      }
      else {
        auStack_1b0[(longlong)(puVar22 + 8)] = (int)dVar29;
      }
      uVar20 = (uint)local_f0;
      goto LAB_140016696;
    }
    if ((int)(uint)local_f0 < (int)uVar20) {
      uVar16 = (ulonglong)((uint)((longlong)puVar22 - local_140) & 7);
      uVar27 = 0;
      puVar10 = puVar22;
      if (0xfffffffffffffff8 < (ulonglong)(local_140 - (longlong)puVar22)) goto LAB_140016490;
      uVar24 = (longlong)puVar22 - local_140 & 0xfffffffffffffff8;
      uVar27 = 0;
      do {
        uVar27 = uVar27 | auStack_1b0[(longlong)(puVar10 + 7)] |
                 auStack_1b0[(longlong)(puVar10 + 6)] | auStack_1b0[(longlong)(puVar10 + 5)] |
                 auStack_1b0[(longlong)(puVar10 + 4)] | auStack_1b0[(longlong)(puVar10 + 3)] |
                 auStack_1b0[(longlong)(puVar10 + 2)] | auStack_1b0[(longlong)(puVar10 + 1)] |
                 auStack_1b0[(longlong)puVar10];
        puVar10 = puVar10 + -8;
        uVar24 = uVar24 - 8;
      } while (uVar24 != 0);
      for (; uVar16 != 0; uVar16 = uVar16 - 1) {
LAB_140016490:
        uVar27 = uVar27 | auStack_1b0[(longlong)(puVar10 + 7)];
        puVar10 = puVar10 + -1;
      }
      if (uVar27 != 0) break;
    }
    uVar9 = uVar9 & 0xffffffff;
    lVar18 = local_250;
    do {
      uVar25 = (int)uVar9 + 1;
      uVar9 = (ulonglong)uVar25;
      lVar19 = lVar18 + 8;
      lVar18 = lVar18 + -1;
    } while (auStack_1b0[lVar19] == 0);
    puVar10 = (undefined *)(longlong)(int)uVar25;
    iVar5 = uVar20 + uVar23;
    do {
      lVar18 = (longlong)iVar5;
      adStack_3a8[(longlong)(puVar22 + (param_4 & 0xffffffff) + 3)] =
           (double)*(int *)(&DAT_140059ad4 +
                           (longlong)puVar22 * 4 + ((ulonglong)pdVar14 & 0xffffffff) * 4);
      if (uVar23 < 4) {
        dVar30 = 0.0;
        lVar19 = 0;
LAB_14001659b:
        lVar18 = lVar18 - lVar19;
        uVar16 = 0;
        do {
          dVar30 = dVar30 + *(double *)(lVar12 + lVar19 * 8 + uVar16 * 8) * adStack_3a8[lVar18 + 3];
          uVar16 = uVar16 + 1;
          lVar18 = lVar18 + -1;
        } while ((uVar8 & 3) != uVar16);
      }
      else {
        dVar30 = 0.0;
        lVar19 = 0;
        pdVar13 = local_128;
        do {
          dVar30 = *pdVar13 * adStack_3a8[lVar18 + lVar19] +
                   pdVar13[-1] * adStack_3a8[lVar18 + lVar19 + 1] +
                   pdVar13[-2] * adStack_3a8[lVar18 + lVar19 + 2] +
                   pdVar13[-3] * adStack_3a8[lVar18 + lVar19 + 3] + dVar30;
          pdVar13 = pdVar13 + 4;
          lVar19 = lVar19 + -4;
        } while (-lVar19 != (ulonglong)(uVar8 & 0xfffffffc));
        if ((ulonglong)(uVar8 & 3) != 0) {
          lVar19 = -lVar19;
          goto LAB_14001659b;
        }
      }
      puVar22 = puVar22 + 1;
      adStack_2f0[(longlong)puVar22] = dVar30;
      iVar5 = iVar5 + 1;
    } while (puVar22 < puVar10);
  } while( true );
  do {
    puVar22 = puVar22 + -1;
    local_120 = (ulonglong)((int)local_120 - 0x18);
    uVar9 = (ulonglong)((int)uVar9 - 1);
    uVar20 = (uint)local_f0;
  } while (auStack_1b0[((ulonglong)puVar22 & 0xffffffff) + 8] == 0);
LAB_140016696:
  uVar8 = (uint)local_120;
  if ((int)uVar8 < 0) {
    uVar23 = -uVar8;
    if (uVar8 < 0xfffffc02) {
      dVar29 = 0.0;
      if (0xfffffbcc < uVar8) {
        uVar27 = -uVar8 - 0x3fe;
        if ((int)uVar23 < (int)(-uVar8 - 0x3fe)) {
          uVar27 = uVar23;
        }
        dVar29 = (double)(~(ulonglong)(uVar27 == 0x35) &
                         (0x10000000000000U >> ((char)uVar27 - 1U & 0x3f)) + 1 >> 1);
      }
    }
    else {
      dVar29 = (double)(0x3ff0000000000000 - ((ulonglong)uVar23 << 0x34));
    }
  }
  else if (uVar8 < 0x400) {
    dVar29 = (double)((local_120 << 0x34) + 0x3ff0000000000000);
  }
  else {
    dVar29 = INFINITY;
  }
  uVar8 = (uint)uVar9;
  if (-1 < (int)uVar8) {
    uVar24 = uVar9 & 0xffffffff;
    uVar16 = uVar24;
    if ((uVar9 & 1) == 0) {
      adStack_2f0[uVar24] = (double)(int)auStack_1b0[uVar24 + 8] * dVar29;
      dVar29 = dVar29 * 5.9604644775390625e-08;
      uVar16 = uVar24 - 1;
    }
    if (uVar8 != 0) {
      do {
        adStack_2f0[uVar16] = (double)(int)auStack_1b0[uVar16 + 8] * dVar29;
        adStack_3a8[uVar16 + 0x16] =
             (double)(int)auStack_1b0[uVar16 + 7] * dVar29 * 5.9604644775390625e-08;
        dVar29 = dVar29 * 5.9604644775390625e-08 * 5.9604644775390625e-08;
        uVar16 = uVar16 - 2;
      } while (uVar16 != 0xffffffffffffffff);
    }
    puVar11 = auStack_2d8 + uVar24 * 8;
    pdVar14 = adStack_2f0 + uVar24;
    do {
      uVar27 = uVar8 - (int)uVar24;
      uVar23 = uVar27;
      if ((int)uVar20 < (int)uVar27) {
        uVar23 = uVar20;
      }
      if ((int)uVar23 < 0) {
        dVar29 = 0.0;
      }
      else {
        uVar16 = (ulonglong)(uVar23 + 1 & 3);
        if (uVar23 < 3) {
          dVar29 = 0.0;
          uVar28 = 0;
        }
        else {
          dVar29 = 0.0;
          uVar28 = 0;
          do {
            dVar29 = (double)(&DAT_14005a5b0)[uVar28] * *(double *)(puVar11 + uVar28 * 8) +
                     (double)(&DAT_14005a5a8)[uVar28] * *(double *)(puVar11 + uVar28 * 8 + -8) +
                     (double)(&DAT_14005a5a0)[uVar28] * *(double *)(puVar11 + uVar28 * 8 + -0x10) +
                     (double)(&DAT_14005a598)[uVar28] * *(double *)(puVar11 + uVar28 * 8 + -0x18) +
                     dVar29;
            uVar28 = uVar28 + 4;
          } while ((uVar23 + 1 & 0xfffffffc) != uVar28);
          if (uVar16 == 0) goto LAB_1400167e4;
        }
        uVar17 = 0;
        do {
          dVar29 = dVar29 + (double)(&DAT_14005a598)[uVar17 + uVar28] * pdVar14[uVar28 + uVar17];
          uVar17 = uVar17 + 1;
        } while (uVar16 != uVar17);
      }
LAB_1400167e4:
      adStack_268[(ulonglong)uVar27 + 7] = dVar29;
      puVar11 = puVar11 + -8;
      pdVar14 = pdVar14 + -1;
      bVar1 = 0 < (longlong)uVar24;
      uVar24 = uVar24 - 1;
    } while (bVar1);
  }
  if (1 < param_5 - 1U) {
    if (param_5 == 0) {
      if ((int)uVar8 < 0) {
        dVar29 = 0.0;
      }
      else {
        uVar9 = uVar9 & 0xffffffff;
        if ((~uVar8 & 7) == 0) {
          dVar29 = 0.0;
        }
        else {
          uVar16 = (ulonglong)(uVar8 + 1 & 7);
          dVar29 = 0.0;
          do {
            dVar29 = dVar29 + adStack_268[uVar9 + 7];
            uVar9 = uVar9 - 1;
            uVar16 = uVar16 - 1;
          } while (uVar16 != 0);
        }
        if (6 < uVar8) {
          do {
            dVar29 = dVar29 + adStack_268[uVar9 + 7] + adStack_268[uVar9 + 6] +
                     adStack_268[uVar9 + 5] + adStack_268[uVar9 + 4] + adStack_268[uVar9 + 3] +
                     adStack_268[uVar9 + 2] + adStack_268[uVar9 + 1] + adStack_268[uVar9];
            uVar9 = uVar9 - 8;
          } while (uVar9 != 0xffffffffffffffff);
        }
      }
      if (iVar5 != 0) {
        dVar29 = -dVar29;
      }
      *(double *)*local_138 = dVar29;
    }
    else {
      dVar29 = 0.0;
      if (0 < (int)uVar8) {
        uVar24 = uVar9 & 0xffffffff;
        dVar30 = adStack_268[uVar24 + 7];
        uVar16 = uVar24;
        if ((uVar9 & 1) != 0) {
          dVar31 = adStack_268[uVar24 + 6] + dVar30;
          adStack_268[uVar24 + 7] = (adStack_268[uVar24 + 6] - dVar31) + dVar30;
          adStack_268[uVar24 + 6] = dVar31;
          uVar16 = uVar24 - 1;
          dVar30 = dVar31;
        }
        if (uVar8 != 1) {
          lVar12 = uVar16 + 2;
          do {
            dVar31 = adStack_268[lVar12 + 4] + dVar30;
            adStack_268[lVar12 + 5] = (adStack_268[lVar12 + 4] - dVar31) + dVar30;
            dVar30 = adStack_268[lVar12 + 3] + dVar31;
            adStack_268[lVar12 + 4] = (adStack_268[lVar12 + 3] - dVar30) + dVar31;
            adStack_268[lVar12 + 3] = dVar30;
            lVar12 = lVar12 + -2;
          } while (2 < lVar12);
          if (uVar8 != 1) {
            uVar9 = uVar24 + 1;
            dVar29 = adStack_268[uVar24 + 7];
            do {
              dVar30 = adStack_268[uVar9 + 5] + dVar29;
              adStack_268[uVar9 + 6] = (adStack_268[uVar9 + 5] - dVar30) + dVar29;
              adStack_268[uVar9 + 5] = dVar30;
              uVar9 = uVar9 - 1;
              dVar29 = dVar30;
            } while (2 < uVar9);
            uVar24 = uVar24 + 1;
            dVar29 = 0.0;
            do {
              dVar29 = dVar29 + adStack_268[uVar24 + 6];
              uVar24 = uVar24 - 1;
            } while (2 < uVar24);
          }
        }
      }
      if (iVar5 == 0) {
        *(double *)*local_138 = local_230;
        *(undefined8 *)(*local_138 + 8) = local_228;
        *(double *)local_138[1] = dVar29;
      }
      else {
        auVar2._8_4_ = (int)local_228;
        auVar2._0_8_ = -local_230;
        auVar2._12_4_ = (uint)((ulonglong)local_228 >> 0x20) ^ 0x80000000;
        *local_138 = auVar2;
        *(double *)local_138[1] = -dVar29;
      }
    }
    goto LAB_140016cfa;
  }
  if ((int)uVar8 < 0) {
    dVar29 = 0.0;
  }
  else {
    uVar9 = uVar9 & 0xffffffff;
    if ((~uVar8 & 7) == 0) {
      dVar29 = 0.0;
    }
    else {
      uVar16 = (ulonglong)(uVar8 + 1 & 7);
      dVar29 = 0.0;
      do {
        dVar29 = dVar29 + adStack_268[uVar9 + 7];
        uVar9 = uVar9 - 1;
        uVar16 = uVar16 - 1;
      } while (uVar16 != 0);
    }
    if (6 < uVar8) {
      do {
        dVar29 = dVar29 + adStack_268[uVar9 + 7] + adStack_268[uVar9 + 6] + adStack_268[uVar9 + 5] +
                 adStack_268[uVar9 + 4] + adStack_268[uVar9 + 3] + adStack_268[uVar9 + 2] +
                 adStack_268[uVar9 + 1] + adStack_268[uVar9];
        uVar9 = uVar9 - 8;
      } while (uVar9 != 0xffffffffffffffff);
    }
  }
  dVar30 = dVar29;
  if (iVar5 != 0) {
    dVar30 = -dVar29;
  }
  *(double *)*local_138 = dVar30;
  local_230 = local_230 - dVar29;
  if (0 < (int)uVar8) {
    lVar12 = 1;
    if (7 < uVar8) {
      uVar9 = 0;
      do {
        uVar16 = uVar9;
        local_230 = local_230 + adStack_268[uVar16 + 8] + adStack_268[uVar16 + 9] +
                    adStack_268[uVar16 + 10] + adStack_268[uVar16 + 0xb] + adStack_268[uVar16 + 0xc]
                    + adStack_268[uVar16 + 0xd] + adStack_268[uVar16 + 0xe] +
                    adStack_268[uVar16 + 0xf];
        uVar9 = uVar16 + 8;
      } while ((ulonglong)(uVar8 & 0x7ffffff8) != uVar16 + 8);
      if ((ulonglong)(uVar8 & 7) == 0) goto LAB_140016ace;
      lVar12 = uVar16 + 9;
    }
    uVar9 = 0;
    do {
      local_230 = local_230 + adStack_268[lVar12 + uVar9 + 7];
      uVar9 = uVar9 + 1;
    } while ((uVar8 & 7) != uVar9);
  }
LAB_140016ace:
  if (iVar5 != 0) {
    local_230 = -local_230;
  }
  *(double *)(*local_138 + 8) = local_230;
LAB_140016cfa:
  return uVar25 & 7;
}

