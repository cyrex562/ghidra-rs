
i32 rem_pio2_large(i32 e0,i32 nx,usize prec)

{
  bool bVar1;
  short sVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  double *pdVar7;
  int iVar8;
  uint *puVar9;
  double *pdVar10;
  uint uVar11;
  uint *puVar12;
  int iVar13;
  int iVar14;
  double *pdVar15;
  uint uVar16;
  uint uVar17;
  int in_a3;
  int *piVar18;
  int in_t0;
  uint uVar19;
  uint uVar20;
  f64 fVar21;
  f64 fVar22;
  double dVar23;
  double dVar24;
  double dVar25;
  double dVar26;
  double dVar27;
  f64 in_f12_13;
  double dVar28;
  double dVar29;
  double dVar30;
  uint local_28c [19];
  double adStack_240 [20];
  double adStack_1a0 [20];
  double adStack_100 [21];
  
                    /* Unresolved local var: i32[20] iq@[DW_OP_breg29(sp): +72]
                       Unresolved local var: f64[20] f@[DW_OP_breg29(sp): +152]
                       Unresolved local var: f64[20] fq@[DW_OP_breg29(sp): +312]
                       Unresolved local var: f64[20] q@[DW_OP_breg29(sp): +472]
                       Unresolved local var: i32 jz@[???]
                       Unresolved local var: i32 jx@[???]
                       Unresolved local var: i32 jv@[???]
                       Unresolved local var: i32 jp@[???]
                       Unresolved local var: i32 jk@[???]
                       Unresolved local var: i32 carry@[???]
                       Unresolved local var: i32 n@[???]
                       Unresolved local var: i32 i@[???]
                       Unresolved local var: i32 j@[???]
                       Unresolved local var: i32 k@[???]
                       Unresolved local var: i32 m@[???]
                       Unresolved local var: i32 q0@[???]
                       Unresolved local var: i32 ih@[???]
                       Unresolved local var: f64 z@[???]
                       Unresolved local var: f64 fw@[???] */
  sVar2 = (short)prec + -3;
  iVar13 = (int)sVar2 / 0x18;
  uVar19 = *(uint *)(__anon_973083542 + in_t0 * 4);
  iVar8 = in_a3 + -1;
  iVar13 = ((int)(short)(sVar2 + (short)iVar13 * -0x18) >> 0xf) + iVar13;
  if (iVar13 < 1) {
    iVar13 = 0;
  }
  uVar3 = prec + iVar13 * -0x18;
  if (-1 < (int)(uVar19 + iVar8)) {
    pdVar7 = adStack_240;
    iVar14 = iVar13 - iVar8;
    piVar18 = (int *)(__anon_973084930 + iVar13 * 4 + in_a3 * -4 + 4);
    do {
      pdVar7 = pdVar7 + 1;
      dVar23 = 0.0;
      if (-1 < iVar14) {
        dVar23 = (double)*piVar18;
      }
      *pdVar7 = dVar23;
      piVar18 = piVar18 + 1;
      iVar14 = iVar14 + 1;
    } while (iVar14 != uVar19 + iVar13 + 1);
  }
  uVar20 = uVar3 - 0x18;
  uVar11 = uVar19;
  if ((int)uVar19 < 1) {
    uVar11 = 0;
  }
  pdVar7 = adStack_240 + in_a3;
  uVar4 = 0;
  do {
    dVar23 = 0.0;
    pdVar10 = (double *)e0;
    iVar14 = iVar8;
    pdVar15 = pdVar7;
    do {
      dVar25 = *pdVar15;
      dVar27 = *pdVar10;
      pdVar10 = pdVar10 + 1;
      iVar14 = iVar14 + -1;
      pdVar15 = pdVar15 + -1;
      dVar23 = dVar27 * dVar25 + dVar23;
    } while (iVar14 != uVar4 - 1);
    iVar8 = iVar8 + 1;
    pdVar7 = pdVar7 + 1;
    bVar1 = uVar4 != uVar11;
    adStack_100[uVar4 + 1] = dVar23;
    uVar4 = uVar4 + 1;
  } while (bVar1);
  uVar11 = 0x3fffff;
  iVar14 = 0x18 - uVar3;
  iVar8 = -0x3e6 - uVar3;
  if (iVar14 < (int)(-0x3e6 - uVar3)) {
    iVar8 = iVar14;
  }
  uVar4 = iVar8 - 1;
  dVar23 = INFINITY;
  uVar16 = 0x100000 >> (uVar4 & 0x1f);
  dVar25 = (double)((ulonglong)(uVar20 * 0x100000 + 0x3ff00000) << 0x20);
  if (0x417 < (int)uVar3) {
    dVar25 = dVar23;
  }
  uVar17 = uVar16;
  uVar6 = 0x200000 << ((uVar4 & 0x3f ^ 0x1f) & 0x1f);
  if ((uVar4 & 0x20) != 0) {
    uVar17 = 0;
    uVar6 = uVar16;
  }
  if (uVar20 == 1) {
    uVar11 = 0x7fffff;
  }
  dVar28 = 0.0;
  uVar16 = uVar17 + (uVar6 + 1 == 0);
  dVar27 = (double)CONCAT44(uVar16 >> 1,
                            (uVar6 + 1 >> 1 | uVar16 * -0x80000000) &
                            ~(uint)((uVar4 & 0x3f) == 0x34));
  if ((int)uVar3 < -0x41b) {
    dVar27 = 0.0;
  }
  dVar29 = 0.125;
  if (-999 < (int)uVar3) {
    dVar27 = (double)((ulonglong)(iVar14 * -0x100000 + 0x3ff00000) << 0x20);
  }
  dVar30 = -8.0;
  uVar4 = uVar19;
  if ((int)uVar3 < 0x18) {
    dVar25 = dVar27;
  }
  do {
    dVar27 = adStack_100[uVar4 + 1];
    local_28c[0] = uVar4 * 4;
    if (uVar4 != 0) {
      pdVar7 = adStack_100 + uVar4;
      puVar9 = local_28c + 1;
      do {
        puVar12 = puVar9 + 1;
        *puVar9 = (int)((double)(int)(dVar27 * 5.9604644775390625e-08) * -16777216.0 + dVar27);
        dVar27 = *pdVar7 + (double)(int)(dVar27 * 5.9604644775390625e-08);
        pdVar7 = pdVar7 + -1;
        puVar9 = puVar12;
      } while (puVar12 != local_28c + 1 + uVar4);
    }
    fVar21 = ldexp__func_29(in_f12_13,uVar17);
    in_f12_13 = (f64)((double)fVar21 * dVar29);
    fVar22 = floor(in_f12_13);
    uVar6 = local_28c[0];
    dVar27 = (double)fVar22 * dVar30 + (double)fVar21;
    uVar16 = (uint)dVar27;
    dVar27 = dVar27 - (double)(int)uVar16;
    if ((int)uVar3 < 0x19) {
      if (uVar20 == 0) {
        iVar8 = *(int *)((int)local_28c + local_28c[0]) >> 0x17;
        goto joined_r0x00036750;
      }
      iVar8 = 0;
      if (0.5 <= dVar27) {
        uVar16 = uVar16 + 1;
        iVar8 = 2;
        if (uVar4 == 0) {
          iVar8 = 2;
          dVar27 = 1.0 - dVar27;
          goto LAB_000367d4;
        }
        goto LAB_0003675c;
      }
    }
    else {
      iVar14 = *(int *)((int)local_28c + local_28c[0]) >> (0x30 - uVar3 & 0x1f);
      iVar8 = *(int *)((int)local_28c + local_28c[0]) - (iVar14 << (0x30 - uVar3 & 0x1f));
      *(int *)((int)local_28c + local_28c[0]) = iVar8;
      iVar8 = iVar8 >> (0x2f - uVar3 & 0x1f);
      uVar16 = iVar14 + uVar16;
joined_r0x00036750:
      if (0 < iVar8) {
        uVar16 = uVar16 + 1;
LAB_0003675c:
        puVar9 = local_28c + 1;
        uVar17 = 0;
        puVar12 = (uint *)((int)puVar9 + uVar6);
        do {
          while( true ) {
            iVar14 = 0xffffff;
            if ((uVar17 != 0) || (iVar14 = 0x1000000, *puVar9 != 0)) break;
            uVar17 = 0;
            puVar9 = puVar9 + 1;
            bVar1 = true;
            if (puVar9 == puVar12) goto LAB_000367a8;
          }
          uVar17 = 1;
          *puVar9 = iVar14 - *puVar9;
          puVar9 = puVar9 + 1;
          bVar1 = false;
        } while (puVar9 != puVar12);
LAB_000367a8:
        if ((int)uVar3 >= 0x19) {
          *(uint *)((int)local_28c + uVar6) = *(uint *)((int)local_28c + uVar6) & uVar11;
        }
        if (iVar8 == 2) {
          iVar8 = 2;
          dVar24 = 1.0 - dVar27;
          dVar27 = dVar24 - dVar25;
          if (bVar1) {
            dVar27 = dVar24;
          }
        }
      }
    }
LAB_000367d4:
    if (dVar27 != dVar28) {
      fVar21 = ldexp__func_29(in_f12_13,uVar17);
      if ((double)fVar21 < 16777216.0) {
        *(int *)((int)local_28c + uVar6 + 4) = (int)(double)fVar21;
      }
      else {
        *(int *)((int)local_28c + uVar6 + 4) =
             (int)((double)(int)((double)fVar21 * 5.9604644775390625e-08) * -16777216.0 +
                  (double)fVar21);
        local_28c[uVar4 + 2] = (int)((double)fVar21 * 5.9604644775390625e-08);
        uVar4 = uVar4 + 1;
        uVar20 = uVar3;
      }
      goto LAB_000369a4;
    }
    if ((int)uVar19 < (int)uVar4) {
      uVar5 = 0;
      puVar9 = (uint *)((int)local_28c + uVar6);
      uVar17 = uVar4;
      do {
        uVar17 = uVar17 - 1;
        uVar5 = *puVar9 | uVar5;
        puVar9 = puVar9 + -1;
      } while ((int)uVar19 < (int)uVar17);
      if (uVar5 != 0) break;
    }
    uVar16 = uVar4;
    puVar9 = local_28c + uVar19;
    do {
      uVar6 = *puVar9;
      uVar16 = uVar16 + 1;
      puVar9 = puVar9 + -1;
    } while (uVar6 == 0);
    pdVar7 = adStack_240 + in_a3 + uVar4 + 1;
    do {
      uVar6 = uVar4 + 1;
      adStack_240[uVar4 + in_a3 + 1] = (double)*(int *)(__anon_973084930 + uVar6 * 4 + iVar13 * 4);
      pdVar10 = (double *)e0;
      pdVar15 = pdVar7;
      iVar8 = in_a3;
      dVar27 = dVar28;
      do {
        dVar24 = *pdVar15;
        dVar26 = *pdVar10;
        pdVar10 = pdVar10 + 1;
        pdVar15 = pdVar15 + -1;
        iVar8 = iVar8 + -1;
        dVar27 = dVar26 * dVar24 + dVar27;
      } while (iVar8 != 0);
      adStack_100[uVar4 + 2] = dVar27;
      pdVar7 = pdVar7 + 1;
      uVar4 = uVar6;
    } while (uVar6 < uVar16);
    uVar17 = 0;
    uVar4 = uVar16;
  } while( true );
  piVar18 = (int *)((int)local_28c + uVar6);
  do {
    iVar13 = *piVar18;
    uVar4 = uVar4 - 1;
    uVar20 = uVar20 - 0x18;
    piVar18 = piVar18 + -1;
  } while (iVar13 == 0);
LAB_000369a4:
                    /* Unresolved local var: u64 mantissa_mask@[???]
                       Unresolved local var: u64 repr@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
  if ((int)uVar20 < 0) {
    if (uVar20 < 0xfffffc02) {
                    /* Unresolved local var: u6 shift@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: bool exact_tie@[???] */
      if (uVar20 < 0xfffffbcd) {
        dVar23 = 0.0;
      }
      else {
        iVar13 = -0x3fe - uVar20;
        if ((int)-uVar20 < (int)(-0x3fe - uVar20)) {
          iVar13 = -uVar20;
        }
        uVar20 = iVar13 - 1;
        uVar6 = 0x100000 >> (uVar20 & 0x1f);
        uVar11 = uVar6;
        uVar3 = 0x200000 << ((uVar20 & 0x3f ^ 0x1f) & 0x1f);
        if ((uVar20 & 0x20) != 0) {
          uVar11 = 0;
          uVar3 = uVar6;
        }
        uVar11 = uVar11 + (uVar3 + 1 == 0);
        dVar23 = (double)CONCAT44(uVar11 >> 1,
                                  (uVar3 + 1 >> 1 | uVar11 * -0x80000000) &
                                  ~(uint)((uVar20 & 0x3f) == 0x34));
      }
      goto joined_r0x00036b70;
    }
  }
  else if (0x3ff < uVar20) goto joined_r0x00036b70;
  dVar23 = (double)((ulonglong)(uVar20 * 0x100000 + 0x3ff00000) << 0x20);
joined_r0x00036b70:
  if (-1 < (int)uVar4) {
    iVar13 = uVar4 + 1;
    puVar9 = local_28c + uVar4 + 1;
    pdVar7 = adStack_100 + uVar4 + 1;
    do {
      uVar3 = *puVar9;
      puVar9 = puVar9 + -1;
      iVar13 = iVar13 + -1;
      dVar25 = dVar23 * (double)(int)uVar3;
      dVar23 = dVar23 * 5.9604644775390625e-08;
      *pdVar7 = dVar25;
      pdVar7 = pdVar7 + -1;
    } while (iVar13 != 0);
    pdVar7 = adStack_100 + uVar4 + 1;
    uVar3 = uVar4;
    do {
      uVar20 = uVar4 - uVar3;
      uVar11 = uVar20;
      if ((int)uVar19 < (int)uVar20) {
        uVar11 = uVar19;
      }
      dVar23 = 0.0;
      if (-1 < (int)uVar11) {
        dVar23 = 0.0;
        pdVar10 = pdVar7;
        pdVar15 = (double *)&__anon_973084980;
        do {
          dVar25 = *pdVar10;
          dVar27 = *pdVar15;
          pdVar10 = pdVar10 + 1;
          pdVar15 = pdVar15 + 1;
          dVar23 = dVar27 * dVar25 + dVar23;
        } while (pdVar15 != (double *)(&DAT_00011cf0 + uVar11));
      }
      pdVar7 = pdVar7 + -1;
      bVar1 = 0 < (int)uVar3;
      adStack_1a0[uVar20 + 1] = dVar23;
      uVar3 = uVar3 - 1;
    } while (bVar1);
  }
  if (in_t0 - 1U < 2) {
    if ((int)uVar4 < 0) {
      dVar23 = 0.0;
    }
    else {
      iVar13 = uVar4 + 1;
      pdVar7 = adStack_1a0 + uVar4 + 1;
      dVar23 = 0.0;
      do {
        dVar25 = *pdVar7;
        pdVar7 = pdVar7 + -1;
        iVar13 = iVar13 + -1;
        dVar23 = dVar23 + dVar25;
      } while (iVar13 != 0);
    }
    dVar25 = -dVar23;
    if (iVar8 == 0) {
      dVar25 = dVar23;
    }
    *(double *)nx = dVar25;
    adStack_1a0[1] = adStack_1a0[1] - dVar23;
    if (0 < (int)uVar4) {
      pdVar7 = adStack_1a0 + 2;
      pdVar10 = pdVar7 + uVar4;
      do {
        dVar23 = *pdVar7;
        pdVar7 = pdVar7 + 1;
        adStack_1a0[1] = adStack_1a0[1] + dVar23;
      } while (pdVar7 != pdVar10);
    }
    dVar23 = -adStack_1a0[1];
    if (iVar8 == 0) {
      dVar23 = adStack_1a0[1];
    }
    *(double *)(nx + 8) = dVar23;
  }
  else if (in_t0 == 0) {
    if ((int)uVar4 < 0) {
      dVar23 = 0.0;
    }
    else {
      iVar13 = uVar4 + 1;
      pdVar7 = adStack_1a0 + uVar4 + 1;
      dVar23 = 0.0;
      do {
        dVar25 = *pdVar7;
        pdVar7 = pdVar7 + -1;
        iVar13 = iVar13 + -1;
        dVar23 = dVar23 + dVar25;
      } while (iVar13 != 0);
    }
    dVar25 = -dVar23;
    if (iVar8 == 0) {
      dVar25 = dVar23;
    }
    *(double *)nx = dVar25;
  }
  else {
    if ((int)uVar4 < 1) {
      dVar23 = 0.0;
    }
    else {
      uVar19 = uVar4 + 1;
      pdVar7 = adStack_1a0 + uVar4 + 1;
      pdVar10 = adStack_1a0 + uVar4;
      dVar23 = adStack_1a0[uVar4 + 1];
      do {
        dVar25 = *pdVar10;
        uVar19 = uVar19 - 1;
        dVar27 = dVar25 + dVar23;
        *pdVar10 = dVar27;
        pdVar10[1] = dVar23 + (dVar25 - dVar27);
        pdVar10 = pdVar10 + -1;
        dVar23 = dVar27;
      } while (1 < uVar19);
      if (uVar4 == 1) {
        dVar23 = 0.0;
      }
      else {
        pdVar10 = adStack_1a0 + uVar4;
        uVar19 = uVar4 + 1;
        dVar23 = adStack_1a0[uVar4 + 1];
        do {
          dVar25 = *pdVar10;
          uVar19 = uVar19 - 1;
          dVar27 = dVar25 + dVar23;
          *pdVar10 = dVar27;
          pdVar10[1] = dVar23 + (dVar25 - dVar27);
          pdVar10 = pdVar10 + -1;
          dVar23 = dVar27;
        } while (2 < uVar19);
        uVar4 = uVar4 + 1;
        dVar23 = 0.0;
        do {
          dVar25 = *pdVar7;
          uVar4 = uVar4 - 1;
          pdVar7 = pdVar7 + -1;
          dVar23 = dVar23 + dVar25;
        } while (2 < uVar4);
      }
    }
    if (iVar8 == 0) {
      *(double *)nx = adStack_1a0[1];
      *(double *)(nx + 0x10) = dVar23;
      *(double *)(nx + 8) = adStack_1a0[2];
    }
    else {
      *(double *)nx = -adStack_1a0[1];
      *(double *)(nx + 0x10) = -dVar23;
      *(double *)(nx + 8) = -adStack_1a0[2];
    }
  }
  return uVar16 & 7;
}

