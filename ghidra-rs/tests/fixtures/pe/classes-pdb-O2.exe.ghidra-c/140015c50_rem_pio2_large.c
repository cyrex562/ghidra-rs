
/* WARNING: Removing unreachable block (ram,0x000140016317) */
/* WARNING: Type propagation algorithm not settling */

int __cdecl
rem_pio2_large(__const_f64 *param_1,__f64 *param_2,int param_3,int param_4,ulong64 param_5)

{
  bool bVar1;
  __f64 _Var2;
  bool bVar3;
  __const_f64 *p_Var4;
  __const_f64 *p_Var5;
  int iVar6;
  int iVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined1 *puVar10;
  int iVar11;
  ulonglong uVar12;
  ulonglong uVar13;
  longlong lVar14;
  longlong lVar15;
  uint uVar16;
  ulong64 *puVar17;
  uint uVar18;
  ulonglong uVar19;
  uint uVar20;
  undefined4 in_register_0000008c;
  uint uVar21;
  uint uVar22;
  ulong64 *puVar23;
  double dVar24;
  double dVar25;
  double dVar26;
  double *pdVar27;
  double *pdVar28;
  double dVar29;
  double adStack_3a8 [23];
  double adStack_2f0 [3];
  undefined1 auStack_2d8 [112];
  double adStack_268 [3];
  longlong local_250;
  double local_248;
  double local_240;
  ulonglong local_238;
  double *local_230;
  ulong64 local_228;
  uint auStack_1b0 [8];
  uint auStack_190 [20];
  longlong local_140;
  __f64 *local_138;
  uint local_12c;
  ulong64 *local_128;
  ulonglong local_120;
  undefined8 local_118;
  int local_10c;
  int local_108;
  uint local_104;
  __const_f64 *local_100;
  ulonglong local_f8;
  ulonglong local_f0;
  
  local_f8 = (ulonglong)(uint)param_3;
  local_138 = param_2;
  local_100 = param_1;
  uVar16 = *(uint *)(&DAT_140059ac0 + param_5 * 4);
  iVar6 = (int)(short)((short)param_3 + -3) / 0x18;
  uVar21 = ((int)(short)((short)iVar6 * -0x18 + (short)param_3 + -3) >> 0xf) + iVar6;
  uVar9 = 0;
  if ((short)uVar21 < 1) {
    uVar21 = 0;
  }
  uVar18 = param_4 - 1;
  uVar21 = uVar21 & 0xffff;
  local_128 = (ulong64 *)(ulonglong)uVar21;
  local_f0 = (ulonglong)uVar16;
  puVar23 = local_128;
  iVar6 = param_3;
  if ((int)(uVar16 + uVar18) < 0) goto LAB_140015e1d;
  uVar22 = uVar21 - uVar18;
  uVar16 = uVar16 + param_4;
  if (uVar16 == 1) {
    uVar13 = 0;
    local_f8._0_4_ = param_3;
    if ((int)uVar22 < 0) goto LAB_140015e13;
LAB_140015d67:
    dVar24 = (double)*(int *)(&DAT_140059ad0 + (ulonglong)uVar22 * 4);
  }
  else {
    uVar13 = 0;
    do {
      dVar25 = 0.0;
      dVar24 = 0.0;
      iVar6 = (int)(uVar22 + uVar13);
      if (-1 < iVar6) {
        dVar24 = (double)*(int *)(&DAT_140059ad0 + (uVar22 + uVar13 & 0xffffffff) * 4);
      }
      adStack_3a8[uVar13 + 3] = dVar24;
      if (-2 < iVar6) {
        dVar25 = (double)*(int *)(&DAT_140059ad4 + uVar13 * 4 + (longlong)(int)uVar22 * 4);
      }
      adStack_3a8[uVar13 + 4] = dVar25;
      uVar13 = uVar13 + 2;
    } while ((uVar16 & 0xfffffffe) != uVar13);
    puVar23 = local_128;
    iVar6 = (int)local_f8;
    if ((uVar16 & 1) == 0) goto LAB_140015e1d;
    uVar22 = uVar22 + (int)uVar13;
    if (-1 < (int)uVar22) goto LAB_140015d67;
LAB_140015e13:
    dVar24 = 0.0;
  }
  adStack_3a8[uVar13 + 3] = dVar24;
  puVar23 = local_128;
  iVar6 = (int)local_f8;
LAB_140015e1d:
  local_f8._0_4_ = iVar6;
  p_Var5 = local_100;
  iVar7 = (int)local_f0;
  local_f8 = (ulonglong)((int)local_f8 + uVar21 * -0x18);
  uVar16 = (param_3 + uVar21 * -0x18) - 0x18;
  local_140 = (longlong)iVar7;
  iVar6 = 0;
  if (0 < iVar7) {
    iVar6 = iVar7;
  }
  p_Var4 = local_100 + 1;
  pdVar28 = adStack_3a8 + (ulonglong)uVar18 + 3;
  do {
    dVar24 = 0.0;
    lVar14 = 0;
    if ((uint)param_4 < 4) {
LAB_140015f13:
      lVar15 = -lVar14;
      uVar13 = 0;
      do {
        dVar24 = dVar24 + (double)(&p_Var5->ptr)[lVar14 + uVar13] * pdVar28[lVar15];
        uVar13 = uVar13 + 1;
        lVar15 = lVar15 + -1;
      } while ((param_4 & 3) != uVar13);
    }
    else {
      puVar17 = &p_Var4->len;
      do {
        dVar24 = (double)*puVar17 * pdVar28[lVar14 + -3] +
                 (double)((__const_f64 *)(puVar17 + -1))->ptr * pdVar28[lVar14 + -2] +
                 (double)puVar17[-2] * pdVar28[lVar14 + -1] +
                 (double)puVar17[-3] * pdVar28[lVar14] + dVar24;
        puVar17 = puVar17 + 4;
        lVar14 = lVar14 + -4;
      } while (-lVar14 != (ulonglong)(param_4 & 0xfffffffc));
      if ((ulonglong)(param_4 & 3) != 0) {
        lVar14 = -lVar14;
        goto LAB_140015f13;
      }
    }
    adStack_2f0[uVar9] = dVar24;
    uVar9 = uVar9 + 1;
    pdVar28 = pdVar28 + 1;
  } while (uVar9 != iVar6 + 1);
  iVar6 = (int)local_f8;
  uVar21 = 0x18 - iVar6;
  local_104 = iVar6 + 0x3e6U;
  if (iVar6 < -0x3e6) {
    dVar24 = 0.0;
  }
  else {
    dVar24 = (double)(0x3ff0000000000000 - ((ulonglong)uVar21 << 0x34));
  }
  local_10c = 0x30 - iVar6;
  local_108 = 0x2f - iVar6;
  uVar18 = -(iVar6 + 0x3e6U);
  local_238 = (ulonglong)uVar21;
  if ((int)uVar21 < (int)uVar18) {
    uVar18 = uVar21;
  }
  local_248 = (double)((0x10000000000000U >> ((char)uVar18 - 1U & 0x3f)) + 1 >> 1 &
                      ~(ulonglong)(uVar18 == 0x35));
  local_120 = (ulonglong)uVar16;
  local_240 = (double)(((ulonglong)uVar16 << 0x34) + 0x3ff0000000000000);
  local_12c = (uint)(uVar16 == 1) << 0x16 | 0x3fffff;
  local_250 = local_140 + -1;
  local_128 = &local_100[1].len;
  local_118 = CONCAT44(in_register_0000008c,param_4);
  uVar9 = local_f0;
  do {
    uVar16 = (uint)uVar9;
    uVar13 = uVar9 & 0xffffffff;
    dVar25 = adStack_2f0[uVar13];
    if (uVar16 != 0) {
      if (uVar16 == 1) {
        uVar12 = 0;
        uVar8 = uVar13;
      }
      else {
        pdVar28 = adStack_3a8 + uVar13 + 0x16;
        uVar12 = 0;
        do {
          dVar29 = *pdVar28 + (double)(int)(dVar25 * 5.9604644775390625e-08);
          dVar26 = (double)(int)(dVar29 * 5.9604644775390625e-08);
          auStack_1b0[uVar12 + 8] =
               (int)(dVar25 - (double)(int)(dVar25 * 5.9604644775390625e-08) * 16777216.0);
          dVar25 = pdVar28[-1] + dVar26;
          auStack_1b0[uVar12 + 9] = (int)(dVar29 - dVar26 * 16777216.0);
          uVar12 = uVar12 + 2;
          pdVar28 = pdVar28 + -2;
        } while ((uVar16 & 0xfffffffe) != uVar12);
        if ((uVar9 & 1) == 0) goto LAB_140016198;
        uVar8 = uVar13 - uVar12;
      }
      auStack_1b0[uVar12 + 8] =
           (int)((double)(int)(dVar25 * 5.9604644775390625e-08) * -16777216.0 + dVar25);
      dVar25 = (double)(int)(dVar25 * 5.9604644775390625e-08) + adStack_3a8[uVar8 + 0x16];
    }
LAB_140016198:
    iVar6 = (int)local_120;
    dVar25 = ldexp__func_38(dVar25,iVar6);
    dVar26 = floor(dVar25 * 0.125);
    dVar25 = dVar26 * -8.0 + dVar25;
    uVar21 = (uint)dVar25;
    dVar25 = dVar25 - (double)(int)dVar25;
    if ((int)local_f8 < 0x19) {
      uVar18 = (uint)local_118;
      if (iVar6 == 0) {
        iVar6 = (int)auStack_1b0[uVar13 + 7] >> 0x17;
        if (0 < iVar6) goto LAB_14001627b;
      }
      else {
        iVar6 = 0;
        if (0.5 <= dVar25) {
          uVar21 = uVar21 + 1;
          iVar6 = 2;
          if (uVar16 != 0) goto joined_r0x000140016253;
          dVar26 = 1.0;
          goto LAB_1400163ef;
        }
      }
    }
    else {
      iVar6 = (int)auStack_1b0[uVar13 + 7] >> ((byte)local_10c & 0x1f);
      uVar21 = uVar21 + iVar6;
      uVar18 = auStack_1b0[uVar13 + 7] - (iVar6 << ((byte)local_10c & 0x1f));
      auStack_1b0[uVar13 + 7] = uVar18;
      iVar6 = (int)uVar18 >> ((byte)local_108 & 0x1f);
      uVar18 = (uint)local_118;
      if (iVar6 < 1) goto LAB_1400163f7;
LAB_14001627b:
      uVar21 = uVar21 + 1;
joined_r0x000140016253:
      if (uVar16 == 1) {
        lVar14 = 0;
        bVar1 = false;
LAB_140016380:
        iVar11 = 0xffffff;
        iVar7 = (int)local_f8;
        if ((bVar1) || (iVar11 = 0x1000000, auStack_1b0[lVar14 + 8] != 0)) {
          auStack_1b0[lVar14 + 8] = iVar11 - auStack_1b0[lVar14 + 8];
          bVar3 = false;
        }
        else {
          bVar3 = true;
        }
      }
      else {
        bVar1 = false;
        uVar12 = 0;
        do {
          while( true ) {
            uVar8 = uVar12;
            iVar7 = 0xffffff;
            if ((!bVar1) && (iVar7 = 0x1000000, auStack_1b0[uVar8 + 8] == 0)) break;
            auStack_1b0[uVar8 + 8] = iVar7 - auStack_1b0[uVar8 + 8];
            uVar22 = auStack_1b0[uVar8 + 9];
            iVar7 = 0xffffff;
LAB_140016290:
            auStack_1b0[uVar8 + 9] = iVar7 - uVar22;
            bVar1 = true;
            bVar3 = false;
            uVar12 = uVar8 + 2;
            if ((ulonglong)(uVar16 & 0xfffffffe) == uVar8 + 2) goto LAB_140016320;
          }
          uVar22 = auStack_1b0[uVar8 + 9];
          iVar7 = 0x1000000;
          if (uVar22 != 0) goto LAB_140016290;
          bVar1 = false;
          bVar3 = true;
          uVar12 = uVar8 + 2;
        } while ((ulonglong)(uVar16 & 0xfffffffe) != uVar8 + 2);
LAB_140016320:
        lVar14 = uVar8 + 2;
        if ((uVar9 & 1) != 0) goto LAB_140016380;
        iVar7 = (int)local_f8;
      }
      if (0x18 < iVar7) {
        auStack_1b0[uVar13 + 7] = auStack_1b0[uVar13 + 7] & local_12c;
      }
      if (iVar6 == 2) {
        dVar26 = 1.0 - dVar25;
        if (!bVar3) {
          if (iVar7 < 0x18) {
            dVar25 = dVar24;
            if (0xffffffca < local_104) {
              dVar25 = local_248;
            }
          }
          else {
            dVar25 = INFINITY;
            if (iVar7 < 0x418) {
              dVar25 = local_240;
            }
          }
LAB_1400163ef:
          dVar26 = dVar26 - dVar25;
        }
        iVar6 = 2;
        dVar25 = dVar26;
      }
    }
LAB_1400163f7:
    p_Var5 = local_100;
    if ((dVar25 != 0.0) || (NAN(dVar25))) {
      dVar24 = ldexp__func_38(dVar25,(int)local_238);
      if (16777216.0 <= dVar24) {
        auStack_1b0[uVar13 + 8] =
             (int)((double)(int)(dVar24 * 5.9604644775390625e-08) * -16777216.0 + dVar24);
        uVar9 = (ulonglong)(uVar16 + 1);
        auStack_1b0[uVar13 + 9] = (int)(dVar24 * 5.9604644775390625e-08);
        local_120 = local_f8 & 0xffffffff;
      }
      else {
        auStack_1b0[uVar13 + 8] = (int)dVar24;
      }
      uVar16 = (uint)local_f0;
      goto LAB_140016696;
    }
    if ((int)(uint)local_f0 < (int)uVar16) {
      uVar8 = (ulonglong)((uint)(uVar13 - local_140) & 7);
      uVar22 = 0;
      uVar12 = uVar13;
      if (0xfffffffffffffff8 < local_140 - uVar13) goto LAB_140016490;
      uVar19 = uVar13 - local_140 & 0xfffffffffffffff8;
      uVar22 = 0;
      do {
        uVar22 = uVar22 | auStack_1b0[uVar12 + 7] | auStack_1b0[uVar12 + 6] |
                 auStack_1b0[uVar12 + 5] | auStack_1b0[uVar12 + 4] | auStack_1b0[uVar12 + 3] |
                 auStack_1b0[uVar12 + 2] | auStack_1b0[uVar12 + 1] | auStack_1b0[uVar12];
        uVar12 = uVar12 - 8;
        uVar19 = uVar19 - 8;
      } while (uVar19 != 0);
      for (; uVar8 != 0; uVar8 = uVar8 - 1) {
LAB_140016490:
        uVar22 = uVar22 | auStack_1b0[uVar12 + 7];
        uVar12 = uVar12 - 1;
      }
      if (uVar22 != 0) break;
    }
    uVar9 = uVar9 & 0xffffffff;
    lVar14 = local_250;
    do {
      uVar21 = (int)uVar9 + 1;
      uVar9 = (ulonglong)uVar21;
      lVar15 = lVar14 + 8;
      lVar14 = lVar14 + -1;
    } while (auStack_1b0[lVar15] == 0);
    iVar6 = uVar16 + uVar18;
    do {
      lVar14 = (longlong)iVar6;
      adStack_3a8[uVar13 + (uint)param_4 + 3] =
           (double)*(int *)(&DAT_140059ad4 + uVar13 * 4 + ((ulonglong)puVar23 & 0xffffffff) * 4);
      if (uVar18 < 4) {
        dVar25 = 0.0;
        lVar15 = 0;
LAB_14001659b:
        lVar14 = lVar14 - lVar15;
        uVar12 = 0;
        do {
          dVar25 = dVar25 + (double)(&p_Var5->ptr)[lVar15 + uVar12] * adStack_3a8[lVar14 + 3];
          uVar12 = uVar12 + 1;
          lVar14 = lVar14 + -1;
        } while ((param_4 & 3) != uVar12);
      }
      else {
        dVar25 = 0.0;
        lVar15 = 0;
        puVar17 = local_128;
        do {
          dVar25 = (double)*puVar17 * adStack_3a8[lVar14 + lVar15] +
                   (double)((__const_f64 *)(puVar17 + -1))->ptr * adStack_3a8[lVar14 + lVar15 + 1] +
                   (double)puVar17[-2] * adStack_3a8[lVar14 + lVar15 + 2] +
                   (double)puVar17[-3] * adStack_3a8[lVar14 + lVar15 + 3] + dVar25;
          puVar17 = puVar17 + 4;
          lVar15 = lVar15 + -4;
        } while (-lVar15 != (ulonglong)(param_4 & 0xfffffffc));
        if ((ulonglong)(param_4 & 3) != 0) {
          lVar15 = -lVar15;
          goto LAB_14001659b;
        }
      }
      uVar13 = uVar13 + 1;
      adStack_2f0[uVar13] = dVar25;
      iVar6 = iVar6 + 1;
    } while (uVar13 < (ulonglong)(longlong)(int)uVar21);
  } while( true );
  do {
    uVar13 = uVar13 - 1;
    local_120 = (ulonglong)((int)local_120 - 0x18);
    uVar9 = (ulonglong)((int)uVar9 - 1);
    uVar16 = (uint)local_f0;
  } while (auStack_1b0[(uVar13 & 0xffffffff) + 8] == 0);
LAB_140016696:
  uVar18 = (uint)local_120;
  if ((int)uVar18 < 0) {
    uVar22 = -uVar18;
    if (uVar18 < 0xfffffc02) {
      dVar24 = 0.0;
      if (0xfffffbcc < uVar18) {
        uVar20 = -uVar18 - 0x3fe;
        if ((int)uVar22 < (int)(-uVar18 - 0x3fe)) {
          uVar20 = uVar22;
        }
        dVar24 = (double)(~(ulonglong)(uVar20 == 0x35) &
                         (0x10000000000000U >> ((char)uVar20 - 1U & 0x3f)) + 1 >> 1);
      }
    }
    else {
      dVar24 = (double)(0x3ff0000000000000 - ((ulonglong)uVar22 << 0x34));
    }
  }
  else if (uVar18 < 0x400) {
    dVar24 = (double)((local_120 << 0x34) + 0x3ff0000000000000);
  }
  else {
    dVar24 = INFINITY;
  }
  uVar18 = (uint)uVar9;
  if (-1 < (int)uVar18) {
    uVar12 = uVar9 & 0xffffffff;
    uVar13 = uVar12;
    if ((uVar9 & 1) == 0) {
      adStack_2f0[uVar12] = (double)(int)auStack_1b0[uVar12 + 8] * dVar24;
      dVar24 = dVar24 * 5.9604644775390625e-08;
      uVar13 = uVar12 - 1;
    }
    if (uVar18 != 0) {
      do {
        adStack_2f0[uVar13] = (double)(int)auStack_1b0[uVar13 + 8] * dVar24;
        adStack_3a8[uVar13 + 0x16] =
             (double)(int)auStack_1b0[uVar13 + 7] * dVar24 * 5.9604644775390625e-08;
        dVar24 = dVar24 * 5.9604644775390625e-08 * 5.9604644775390625e-08;
        uVar13 = uVar13 - 2;
      } while (uVar13 != 0xffffffffffffffff);
    }
    puVar10 = auStack_2d8 + uVar12 * 8;
    pdVar28 = adStack_2f0 + uVar12;
    do {
      uVar20 = uVar18 - (int)uVar12;
      uVar22 = uVar20;
      if ((int)uVar16 < (int)uVar20) {
        uVar22 = uVar16;
      }
      if ((int)uVar22 < 0) {
        dVar24 = 0.0;
      }
      else {
        uVar13 = (ulonglong)(uVar22 + 1 & 3);
        if (uVar22 < 3) {
          dVar24 = 0.0;
          uVar8 = 0;
        }
        else {
          dVar24 = 0.0;
          uVar8 = 0;
          do {
            dVar24 = (double)(&DAT_14005a5b0)[uVar8] * *(double *)(puVar10 + uVar8 * 8) +
                     (double)(&DAT_14005a5a8)[uVar8] * *(double *)(puVar10 + uVar8 * 8 + -8) +
                     (double)(&DAT_14005a5a0)[uVar8] * *(double *)(puVar10 + uVar8 * 8 + -0x10) +
                     (double)(&DAT_14005a598)[uVar8] * *(double *)(puVar10 + uVar8 * 8 + -0x18) +
                     dVar24;
            uVar8 = uVar8 + 4;
          } while ((uVar22 + 1 & 0xfffffffc) != uVar8);
          if (uVar13 == 0) goto LAB_1400167e4;
        }
        uVar19 = 0;
        do {
          dVar24 = dVar24 + (double)(&DAT_14005a598)[uVar19 + uVar8] * pdVar28[uVar8 + uVar19];
          uVar19 = uVar19 + 1;
        } while (uVar13 != uVar19);
      }
LAB_1400167e4:
      adStack_268[(ulonglong)uVar20 + 7] = dVar24;
      puVar10 = puVar10 + -8;
      pdVar28 = pdVar28 + -1;
      bVar1 = 0 < (longlong)uVar12;
      uVar12 = uVar12 - 1;
    } while (bVar1);
  }
  if (1 < param_5 - 1) {
    if (param_5 == 0) {
      if ((int)uVar18 < 0) {
        pdVar28 = (double *)0x0;
      }
      else {
        uVar9 = uVar9 & 0xffffffff;
        if ((~uVar18 & 7) == 0) {
          pdVar28 = (double *)0x0;
        }
        else {
          uVar13 = (ulonglong)(uVar18 + 1 & 7);
          pdVar28 = (double *)0x0;
          do {
            pdVar28 = (double *)((double)pdVar28 + adStack_268[uVar9 + 7]);
            uVar9 = uVar9 - 1;
            uVar13 = uVar13 - 1;
          } while (uVar13 != 0);
        }
        if (6 < uVar18) {
          do {
            pdVar28 = (double *)
                      ((double)pdVar28 + adStack_268[uVar9 + 7] + adStack_268[uVar9 + 6] +
                       adStack_268[uVar9 + 5] + adStack_268[uVar9 + 4] + adStack_268[uVar9 + 3] +
                       adStack_268[uVar9 + 2] + adStack_268[uVar9 + 1] + adStack_268[uVar9]);
            uVar9 = uVar9 - 8;
          } while (uVar9 != 0xffffffffffffffff);
        }
      }
      if (iVar6 != 0) {
        pdVar28 = (double *)((ulonglong)pdVar28 ^ 0x8000000000000000);
      }
      local_138->ptr = pdVar28;
    }
    else {
      pdVar28 = (double *)0x0;
      if (0 < (int)uVar18) {
        uVar12 = uVar9 & 0xffffffff;
        dVar24 = adStack_268[uVar12 + 7];
        uVar13 = uVar12;
        if ((uVar9 & 1) != 0) {
          dVar25 = adStack_268[uVar12 + 6] + dVar24;
          adStack_268[uVar12 + 7] = (adStack_268[uVar12 + 6] - dVar25) + dVar24;
          adStack_268[uVar12 + 6] = dVar25;
          uVar13 = uVar12 - 1;
          dVar24 = dVar25;
        }
        if (uVar18 != 1) {
          lVar14 = uVar13 + 2;
          do {
            dVar25 = adStack_268[lVar14 + 4] + dVar24;
            adStack_268[lVar14 + 5] = (adStack_268[lVar14 + 4] - dVar25) + dVar24;
            dVar24 = adStack_268[lVar14 + 3] + dVar25;
            adStack_268[lVar14 + 4] = (adStack_268[lVar14 + 3] - dVar24) + dVar25;
            adStack_268[lVar14 + 3] = dVar24;
            lVar14 = lVar14 + -2;
          } while (2 < lVar14);
          if (uVar18 != 1) {
            uVar9 = uVar12 + 1;
            dVar24 = adStack_268[uVar12 + 7];
            do {
              dVar25 = adStack_268[uVar9 + 5] + dVar24;
              adStack_268[uVar9 + 6] = (adStack_268[uVar9 + 5] - dVar25) + dVar24;
              adStack_268[uVar9 + 5] = dVar25;
              uVar9 = uVar9 - 1;
              dVar24 = dVar25;
            } while (2 < uVar9);
            uVar12 = uVar12 + 1;
            pdVar28 = (double *)0x0;
            do {
              pdVar28 = (double *)((double)pdVar28 + adStack_268[uVar12 + 6]);
              uVar12 = uVar12 - 1;
            } while (2 < uVar12);
          }
        }
      }
      if (iVar6 == 0) {
        local_138->ptr = local_230;
        local_138->len = local_228;
        local_138[1].ptr = pdVar28;
      }
      else {
        _Var2.len._0_4_ = (int)local_228;
        _Var2.ptr = (double *)((ulonglong)local_230 ^ 0x8000000000000000);
        _Var2.len._4_4_ = (uint)(local_228 >> 0x20) ^ 0x80000000;
        *local_138 = _Var2;
        local_138[1].ptr = (double *)((ulonglong)pdVar28 ^ 0x8000000000000000);
      }
    }
    goto LAB_140016cfa;
  }
  if ((int)uVar18 < 0) {
    pdVar28 = (double *)0x0;
  }
  else {
    uVar9 = uVar9 & 0xffffffff;
    if ((~uVar18 & 7) == 0) {
      pdVar28 = (double *)0x0;
    }
    else {
      uVar13 = (ulonglong)(uVar18 + 1 & 7);
      pdVar28 = (double *)0x0;
      do {
        pdVar28 = (double *)((double)pdVar28 + adStack_268[uVar9 + 7]);
        uVar9 = uVar9 - 1;
        uVar13 = uVar13 - 1;
      } while (uVar13 != 0);
    }
    if (6 < uVar18) {
      do {
        pdVar28 = (double *)
                  ((double)pdVar28 + adStack_268[uVar9 + 7] + adStack_268[uVar9 + 6] +
                   adStack_268[uVar9 + 5] + adStack_268[uVar9 + 4] + adStack_268[uVar9 + 3] +
                   adStack_268[uVar9 + 2] + adStack_268[uVar9 + 1] + adStack_268[uVar9]);
        uVar9 = uVar9 - 8;
      } while (uVar9 != 0xffffffffffffffff);
    }
  }
  pdVar27 = pdVar28;
  if (iVar6 != 0) {
    pdVar27 = (double *)((ulonglong)pdVar28 ^ 0x8000000000000000);
  }
  local_138->ptr = pdVar27;
  dVar24 = (double)local_230 - (double)pdVar28;
  if (0 < (int)uVar18) {
    lVar14 = 1;
    if (7 < uVar18) {
      uVar9 = 0;
      do {
        uVar13 = uVar9;
        dVar24 = dVar24 + adStack_268[uVar13 + 8] + adStack_268[uVar13 + 9] +
                 adStack_268[uVar13 + 10] + adStack_268[uVar13 + 0xb] + adStack_268[uVar13 + 0xc] +
                 adStack_268[uVar13 + 0xd] + adStack_268[uVar13 + 0xe] + adStack_268[uVar13 + 0xf];
        uVar9 = uVar13 + 8;
      } while ((ulonglong)(uVar18 & 0x7ffffff8) != uVar13 + 8);
      if ((ulonglong)(uVar18 & 7) == 0) goto LAB_140016ace;
      lVar14 = uVar13 + 9;
    }
    uVar9 = 0;
    do {
      dVar24 = dVar24 + adStack_268[lVar14 + uVar9 + 7];
      uVar9 = uVar9 + 1;
    } while ((uVar18 & 7) != uVar9);
  }
LAB_140016ace:
  if (iVar6 != 0) {
    dVar24 = -dVar24;
  }
  local_138->len = (ulong64)dVar24;
LAB_140016cfa:
  return uVar21 & 7;
}

