
i32 rem_pio2_large(i32 e0,i32 nx,usize prec)

{
  short sVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint *puVar8;
  uint uVar9;
  double *pdVar10;
  double *pdVar11;
  uint uVar12;
  double *pdVar13;
  int in_r3;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint uVar17;
  uint uVar18;
  int iVar19;
  int iVar20;
  bool bVar21;
  uint in_fpscr;
  f64 fVar22;
  f64 fVar23;
  double dVar24;
  double dVar25;
  double dVar26;
  double dVar27;
  double dVar28;
  double dVar29;
  double dVar30;
  int in_stack_00000000;
  uint local_2a4 [19];
  double adStack_258 [20];
  double adStack_1b8 [20];
  double adStack_118 [22];
  
  dVar27 = DAT_0002d510;
  dVar29 = DAT_0002d508;
                    /* Unresolved local var: i32[20] iq@[DW_OP_breg13(sp): +48]
                       Unresolved local var: f64[20] f@[DW_OP_breg13(sp): +128]
                       Unresolved local var: f64[20] fq@[DW_OP_breg13(sp): +288]
                       Unresolved local var: f64[20] q@[???]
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
  dVar24 = DAT_0002d500;
  sVar1 = (short)prec + -3;
  uVar18 = *(uint *)(DAT_0002d8c0 + 0x2cfd4 + in_stack_00000000 * 4);
  iVar5 = (int)sVar1 / 0x18;
  uVar3 = iVar5 + ((int)(short)(sVar1 + (short)iVar5 * -0x18) >> 0xf);
  uVar3 = uVar3 & ~((int)uVar3 >> 0x1f);
  uVar4 = prec + uVar3 * -0x18;
  local_2a4[0] = uVar4;
  iVar5 = in_r3 + -1;
  iVar20 = DAT_0002d8c4 + 0x2d014;
  if (-1 < (int)(uVar18 + iVar5)) {
    uVar17 = uVar3 - iVar5;
    pdVar11 = adStack_258 + 1;
    iVar14 = uVar18 + in_r3;
    do {
      while (uVar17 < 0x80000000) {
        dVar25 = (double)VectorSignedToFloat(*(undefined4 *)(iVar20 + uVar17 * 4),
                                             (byte)(in_fpscr >> 0x16) & 3);
        *pdVar11 = dVar25;
        pdVar11 = pdVar11 + 1;
        uVar17 = uVar17 + 1;
        iVar14 = iVar14 + -1;
        if (iVar14 == 0) goto LAB_0002d060;
      }
      *pdVar11 = 0.0;
      pdVar11 = pdVar11 + 1;
      uVar17 = uVar17 + 1;
      iVar14 = iVar14 + -1;
    } while (iVar14 != 0);
  }
LAB_0002d060:
  uVar16 = 0;
  uVar17 = uVar4 - 0x18;
  pdVar11 = adStack_258 + in_r3;
  do {
    dVar25 = 0.0;
    iVar14 = iVar5;
    pdVar10 = pdVar11;
    pdVar13 = (double *)e0;
    do {
      dVar30 = *pdVar13;
      pdVar13 = pdVar13 + 1;
      bVar21 = iVar14 != 0;
      dVar28 = *pdVar10;
      pdVar10 = pdVar10 + -1;
      dVar25 = dVar25 + dVar30 * dVar28;
      iVar14 = iVar14 + -1;
    } while (bVar21);
    pdVar11 = pdVar11 + 1;
    bVar21 = uVar16 != (uVar18 & ~((int)uVar18 >> 0x1f));
    adStack_118[uVar16 + 1] = dVar25;
    uVar16 = uVar16 + 1;
  } while (bVar21);
  iVar14 = 0x18 - uVar4;
  uVar16 = 0x3fffff;
  iVar5 = -0x3e6 - uVar4;
  if (iVar14 < (int)(-0x3e6 - uVar4)) {
    iVar5 = iVar14;
  }
  uVar6 = iVar5 - 1U & 0x3f;
  uVar15 = uVar6 - 0x20;
  uVar7 = 0x100000 << (0x20 - uVar6 & 0xff);
  if (-1 < (int)uVar15) {
    uVar7 = 0x100000 >> (uVar15 & 0xff);
  }
  uVar12 = 0x100000 >> uVar6;
  if (-1 < (int)uVar15) {
    uVar12 = 0;
  }
  uVar12 = uVar12 + (0xfffffffe < uVar7);
  if (uVar17 == 1) {
    uVar16 = 0x7fffff;
  }
  dVar25 = (double)CONCAT44(uVar12 >> 1,
                            ((uint)((byte)uVar12 & 1) << 0x1f | uVar7 + 1 >> 1) &
                            ~(uint)(uVar6 == 0x34));
  if ((int)uVar4 < -0x41b) {
    dVar25 = 0.0;
  }
  dVar28 = (double)((ulonglong)(uVar17 * 0x100000 + 0x3ff00000) << 0x20);
  if (0x417 < (int)uVar4) {
    dVar28 = DAT_0002d500;
  }
  uVar7 = 0x30 - uVar4;
  if (-999 < (int)uVar4) {
    dVar25 = (double)((ulonglong)(iVar14 * -0x100000 + 0x3ff00000) << 0x20);
  }
  if ((int)uVar4 < 0x18) {
    dVar28 = dVar25;
  }
  dVar25 = adStack_118[uVar18 + 1];
  uVar6 = uVar18;
  do {
    if (uVar6 != 0) {
      puVar8 = local_2a4;
      pdVar11 = adStack_118 + uVar6;
      uVar15 = uVar6;
      do {
        puVar8 = puVar8 + 1;
        uVar15 = uVar15 - 1;
        dVar26 = (double)VectorSignedToFloat((int)(longlong)(dVar25 * dVar29),
                                             (byte)(in_fpscr >> 0x16) & 3);
        dVar30 = dVar25 + dVar26 * dVar27;
        dVar25 = *pdVar11;
        pdVar11 = pdVar11 + -1;
        dVar25 = dVar25 + dVar26;
        *puVar8 = (uint)(longlong)dVar30;
      } while (uVar15 != 0);
    }
    fVar22 = ldexp__func_38((f64)dVar25,uVar17);
    fVar23 = floor((f64)((double)fVar22 * 0.125));
    dVar25 = (double)fVar22 + (double)fVar23 * -8.0;
    uVar15 = (uint)(longlong)dVar25;
    dVar30 = (double)VectorSignedToFloat(uVar15,(byte)(in_fpscr >> 0x16) & 3);
    dVar25 = dVar25 - dVar30;
    if ((int)local_2a4[0] < 0x19) {
      if (uVar17 == 0) {
        iVar5 = (int)local_2a4[uVar6] >> 0x17;
        goto joined_r0x0002d2c4;
      }
      iVar5 = 0;
      uVar12 = in_fpscr & 0xfffffff;
      uVar9 = uVar12 | (uint)(dVar25 < 0.5) << 0x1f;
      in_fpscr = uVar9 | (uint)NAN(dVar25) << 0x1c;
      if ((byte)(uVar9 >> 0x1f) != ((byte)(in_fpscr >> 0x1c) & 1)) goto joined_r0x0002d3c4;
      uVar15 = uVar15 + 1;
      iVar5 = 2;
      if (uVar6 != 0) goto LAB_0002d338;
      dVar25 = 1.0 - dVar25;
      in_fpscr = uVar12;
    }
    else {
      uVar12 = local_2a4[uVar6];
      uVar15 = uVar15 + ((int)uVar12 >> (uVar7 & 0xff));
      uVar12 = uVar12 - (((int)uVar12 >> (uVar7 & 0xff)) << (uVar7 & 0xff));
      local_2a4[uVar6] = uVar12;
      iVar5 = (int)uVar12 >> (0x2f - uVar4 & 0xff);
joined_r0x0002d2c4:
      if (0 < iVar5) {
        uVar15 = uVar15 + 1;
LAB_0002d338:
        puVar8 = local_2a4 + 1;
        bVar21 = false;
        uVar12 = uVar6;
        do {
          while( true ) {
            iVar19 = 0xffffff;
            if (!bVar21) {
              iVar19 = 0x1000000;
            }
            if (bVar21 || *puVar8 != 0) break;
            bVar21 = false;
            bVar2 = true;
            puVar8 = puVar8 + 1;
            uVar12 = uVar12 - 1;
            if (uVar12 == 0) goto LAB_0002d390;
          }
          *puVar8 = iVar19 - *puVar8;
          bVar21 = true;
          bVar2 = false;
          puVar8 = puVar8 + 1;
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
LAB_0002d390:
        if (0x18 < (int)local_2a4[0]) {
          local_2a4[uVar6] = local_2a4[uVar6] & uVar16;
        }
        if (iVar5 == 2) {
          dVar30 = 1.0 - dVar25;
          iVar5 = 2;
          dVar25 = dVar30 - dVar28;
          if (bVar2) {
            dVar25 = dVar30;
          }
        }
      }
joined_r0x0002d3c4:
      in_fpscr = in_fpscr & 0xfffffff;
    }
    if (dVar25 != 0.0) {
      fVar22 = ldexp__func_38((f64)dVar25,iVar14);
      uVar3 = in_fpscr & 0xfffffff | (uint)((double)fVar22 < DAT_0002d8b8) << 0x1f;
      in_fpscr = uVar3 | (uint)(NAN((double)fVar22) || NAN(DAT_0002d8b8)) << 0x1c;
      if ((byte)(uVar3 >> 0x1f) == ((byte)(in_fpscr >> 0x1c) & 1)) {
        uVar4 = uVar6 + 1;
        uVar3 = (uint)(longlong)((double)fVar22 * dVar29);
        dVar25 = (double)VectorSignedToFloat(uVar3,(byte)(in_fpscr >> 0x16) & 3);
        local_2a4[uVar6 + 2] = uVar3;
        local_2a4[uVar6 + 1] = (uint)(longlong)((double)fVar22 + dVar25 * dVar27);
      }
      else {
        local_2a4[uVar6 + 1] = (uint)(longlong)(double)fVar22;
        uVar4 = uVar6;
        local_2a4[0] = uVar17;
      }
      goto LAB_0002d570;
    }
    if ((int)uVar18 < (int)uVar6) {
      uVar9 = 0;
      uVar12 = uVar6;
      do {
        puVar8 = local_2a4 + uVar12;
        uVar12 = uVar12 - 1;
        uVar9 = *puVar8 | uVar9;
      } while ((int)uVar18 < (int)uVar12);
      if (uVar9 != 0) break;
    }
    uVar12 = uVar6;
    uVar15 = uVar18;
    do {
      uVar9 = uVar12;
      puVar8 = local_2a4 + uVar15;
      uVar12 = uVar9 + 1;
      uVar15 = uVar15 - 1;
    } while (*puVar8 == 0);
    pdVar11 = adStack_258 + in_r3 + uVar6 + 1;
    do {
      uVar15 = uVar6 + 1;
      dVar25 = 0.0;
      dVar30 = (double)VectorSignedToFloat(*(undefined4 *)(iVar20 + uVar3 * 4 + uVar15 * 4),
                                           (byte)(in_fpscr >> 0x16) & 3);
      adStack_258[uVar6 + in_r3 + 1] = dVar30;
      pdVar10 = pdVar11;
      pdVar13 = (double *)e0;
      iVar5 = in_r3;
      do {
        dVar26 = *pdVar13;
        pdVar13 = pdVar13 + 1;
        iVar5 = iVar5 + -1;
        dVar30 = *pdVar10;
        pdVar10 = pdVar10 + -1;
        dVar25 = dVar25 + dVar26 * dVar30;
      } while (iVar5 != 0);
      pdVar11 = pdVar11 + 1;
      adStack_118[uVar6 + 2] = dVar25;
      uVar6 = uVar15;
    } while (uVar15 < uVar12);
    dVar25 = adStack_118[uVar9 + 2];
    uVar6 = uVar12;
  } while( true );
  do {
    puVar8 = local_2a4 + uVar6;
    uVar4 = uVar6 - 1;
    local_2a4[0] = uVar17 - 0x18;
    uVar6 = uVar4;
    uVar17 = local_2a4[0];
  } while (*puVar8 == 0);
LAB_0002d570:
                    /* Unresolved local var: u64 mantissa_mask@[???]
                       Unresolved local var: u64 repr@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
  if ((int)local_2a4[0] < 0) {
    if (local_2a4[0] < 0xfffffc02) {
      dVar24 = 0.0;
                    /* Unresolved local var: u6 shift@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: bool exact_tie@[???] */
      if (0xfffffbcc < local_2a4[0]) {
        iVar20 = -0x3fe - local_2a4[0];
        if ((int)-local_2a4[0] < (int)(-0x3fe - local_2a4[0])) {
          iVar20 = -local_2a4[0];
        }
        uVar17 = iVar20 - 1U & 0x3f;
        uVar16 = uVar17 - 0x20;
        uVar3 = 0x100000 << (0x20 - uVar17 & 0xff);
        if (-1 < (int)uVar16) {
          uVar3 = 0x100000 >> (uVar16 & 0xff);
        }
        uVar7 = 0x100000 >> uVar17;
        if (-1 < (int)uVar16) {
          uVar7 = 0;
        }
        uVar7 = uVar7 + (0xfffffffe < uVar3);
        dVar24 = (double)CONCAT44(uVar7 >> 1,
                                  ((uint)((byte)uVar7 & 1) << 0x1f | uVar3 + 1 >> 1) &
                                  ~(uint)(uVar17 == 0x34));
      }
      goto LAB_0002d5c8;
    }
  }
  else if (local_2a4[0] >> 10 != 0) goto LAB_0002d5c8;
  dVar24 = (double)((ulonglong)(local_2a4[0] * 0x100000 + 0x3ff00000) << 0x20);
LAB_0002d5c8:
  if (-1 < (int)uVar4) {
    iVar20 = -uVar4;
    pdVar11 = adStack_118 + uVar4 + 1;
    do {
      iVar14 = 1 - iVar20;
      iVar20 = iVar20 + 1;
      dVar27 = (double)VectorSignedToFloat(local_2a4[iVar14],(byte)(in_fpscr >> 0x16) & 3);
      dVar27 = dVar24 * dVar27;
      dVar24 = dVar24 * dVar29;
      *pdVar11 = dVar27;
      pdVar11 = pdVar11 + -1;
    } while (iVar20 != 1);
    pdVar11 = adStack_118 + uVar4 + 1;
    uVar3 = uVar4;
    do {
      uVar16 = uVar4 - uVar3;
      dVar24 = 0.0;
      uVar17 = uVar16;
      if ((int)uVar18 < (int)uVar16) {
        uVar17 = uVar18;
      }
      if (-1 < (int)uVar17) {
        iVar20 = uVar17 + 1;
        pdVar10 = pdVar11;
        pdVar13 = (double *)(DAT_0002d8c8 + 0x2d620);
        do {
          dVar29 = *pdVar10;
          pdVar10 = pdVar10 + 1;
          iVar20 = iVar20 + -1;
          dVar27 = *pdVar13;
          pdVar13 = pdVar13 + 1;
          dVar24 = dVar24 + dVar27 * dVar29;
        } while (iVar20 != 0);
      }
      pdVar11 = pdVar11 + -1;
      adStack_1b8[uVar16 + 1] = dVar24;
      bVar21 = 0 < (int)uVar3;
      uVar3 = uVar3 - 1;
    } while (bVar21);
  }
  if (in_stack_00000000 - 1U < 2) {
    dVar24 = 0.0;
    if (-1 < (int)uVar4) {
      iVar20 = uVar4 + 1;
      pdVar11 = adStack_1b8 + uVar4 + 1;
      do {
        dVar29 = *pdVar11;
        pdVar11 = pdVar11 + -1;
        iVar20 = iVar20 + -1;
        dVar24 = dVar24 + dVar29;
      } while (iVar20 != 0);
    }
    adStack_1b8[1] = adStack_1b8[1] - dVar24;
    dVar29 = -dVar24;
    if (iVar5 == 0) {
      dVar29 = dVar24;
    }
    *(double *)nx = dVar29;
    if (0 < (int)uVar4) {
      pdVar11 = adStack_1b8 + 2;
      do {
        dVar24 = *pdVar11;
        pdVar11 = pdVar11 + 1;
        uVar4 = uVar4 - 1;
        adStack_1b8[1] = adStack_1b8[1] + dVar24;
      } while (uVar4 != 0);
    }
    dVar24 = -adStack_1b8[1];
    if (iVar5 == 0) {
      dVar24 = adStack_1b8[1];
    }
    *(double *)(nx + 8) = dVar24;
  }
  else {
    dVar24 = 0.0;
    if (in_stack_00000000 == 0) {
      if (-1 < (int)uVar4) {
        iVar20 = uVar4 + 1;
        pdVar11 = adStack_1b8 + uVar4 + 1;
        do {
          dVar29 = *pdVar11;
          pdVar11 = pdVar11 + -1;
          iVar20 = iVar20 + -1;
          dVar24 = dVar24 + dVar29;
        } while (iVar20 != 0);
      }
      dVar29 = -dVar24;
      if (iVar5 == 0) {
        dVar29 = dVar24;
      }
      *(double *)nx = dVar29;
    }
    else {
      if (0 < (int)uVar4) {
        uVar3 = uVar4 + 1;
        pdVar11 = adStack_1b8 + uVar4 + 1;
        pdVar10 = adStack_1b8 + uVar4;
        dVar29 = *pdVar11;
        do {
          uVar3 = uVar3 - 1;
          dVar27 = *pdVar10 + dVar29;
          pdVar10[1] = dVar29 + (*pdVar10 - dVar27);
          *pdVar10 = dVar27;
          pdVar10 = pdVar10 + -1;
          dVar29 = dVar27;
        } while (1 < uVar3);
        if (uVar4 != 1) {
          pdVar10 = adStack_1b8 + uVar4;
          uVar3 = uVar4 + 1;
          dVar24 = *pdVar11;
          do {
            uVar3 = uVar3 - 1;
            dVar29 = *pdVar10 + dVar24;
            pdVar10[1] = dVar24 + (*pdVar10 - dVar29);
            *pdVar10 = dVar29;
            pdVar10 = pdVar10 + -1;
            dVar24 = dVar29;
          } while (2 < uVar3);
          dVar24 = 0.0;
          uVar4 = uVar4 + 1;
          do {
            dVar29 = *pdVar11;
            uVar4 = uVar4 - 1;
            pdVar11 = pdVar11 + -1;
            dVar24 = dVar24 + dVar29;
          } while (2 < uVar4);
        }
      }
      if (iVar5 != 0) {
        adStack_1b8[1] = -adStack_1b8[1];
        dVar24 = -dVar24;
        adStack_1b8[2] = -adStack_1b8[2];
      }
      *(double *)nx = adStack_1b8[1];
      *(double *)(nx + 8) = adStack_1b8[2];
      *(double *)(nx + 0x10) = dVar24;
    }
  }
  return uVar15 & 7;
}

