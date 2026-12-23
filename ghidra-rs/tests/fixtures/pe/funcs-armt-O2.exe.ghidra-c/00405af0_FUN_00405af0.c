
uint FUN_00405af0(double *param_1,double *param_2,int param_3,int param_4,int param_5)

{
  short sVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint *puVar7;
  uint uVar8;
  double *pdVar9;
  double *pdVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  double *pdVar16;
  uint uVar17;
  int iVar18;
  bool bVar19;
  uint in_fpscr;
  undefined4 uVar20;
  double dVar21;
  undefined4 extraout_s1;
  undefined4 extraout_s1_00;
  undefined4 extraout_s1_01;
  double dVar22;
  double dVar23;
  double dVar24;
  double dVar25;
  uint local_29c [19];
  double adStack_250 [20];
  double adStack_1b0 [20];
  double adStack_110 [29];
  
  sVar1 = (short)param_3 + -3;
  iVar18 = param_4 + -1;
  uVar17 = *(uint *)(&DAT_0042c310 + param_5 * 4);
  iVar5 = (int)sVar1 / 0x18;
  uVar3 = iVar5 + ((int)(short)(sVar1 + (short)iVar5 * -0x18) >> 0xf);
  uVar3 = uVar3 & ~((int)uVar3 >> 0x1f);
  uVar4 = param_3 + uVar3 * -0x18;
  local_29c[0] = uVar4;
  if (-1 < (int)(uVar17 + iVar18)) {
    uVar13 = uVar3 - iVar18;
    pdVar9 = adStack_250 + 1;
    iVar5 = uVar17 + param_4;
    do {
      while (0x7fffffff < uVar13) {
        *pdVar9 = 0.0;
        pdVar9 = pdVar9 + 1;
        uVar13 = uVar13 + 1;
        iVar5 = iVar5 + -1;
        if (iVar5 == 0) goto LAB_00405b8e;
      }
      dVar22 = (double)VectorSignedToFloat(*(undefined4 *)(&DAT_0042c320 + uVar13 * 4),
                                           (byte)(in_fpscr >> 0x16) & 3);
      *pdVar9 = dVar22;
      pdVar9 = pdVar9 + 1;
      uVar13 = uVar13 + 1;
      iVar5 = iVar5 + -1;
    } while (iVar5 != 0);
  }
LAB_00405b8e:
  pdVar9 = adStack_250 + param_4;
  uVar13 = 0;
  do {
    dVar22 = 0.0;
    iVar5 = iVar18;
    pdVar10 = pdVar9;
    pdVar16 = param_1;
    do {
      dVar25 = *pdVar16;
      pdVar16 = pdVar16 + 1;
      bVar19 = iVar5 != 0;
      dVar24 = *pdVar10;
      pdVar10 = pdVar10 + -1;
      dVar22 = dVar22 + dVar25 * dVar24;
      iVar5 = iVar5 + -1;
    } while (bVar19);
    pdVar9 = pdVar9 + 1;
    bVar19 = uVar13 != (uVar17 & ~((int)uVar17 >> 0x1f));
    adStack_110[uVar13 + 1] = dVar22;
    uVar13 = uVar13 + 1;
  } while (bVar19);
  uVar15 = 0x18 - uVar4;
  uVar13 = uVar4 - 0x18;
  uVar6 = 0xfffffc1a - uVar4;
  if ((int)uVar15 < (int)(0xfffffc1a - uVar4)) {
    uVar6 = uVar15;
  }
  uVar6 = uVar6 - 1 & 0x3f;
  uVar14 = uVar6 - 0x20;
  uVar11 = 0x100000 << (0x20 - uVar6 & 0xff);
  if (-1 < (int)uVar14) {
    uVar11 = 0x100000 >> (uVar14 & 0xff);
  }
  uVar12 = 0x100000 >> uVar6;
  if (-1 < (int)uVar14) {
    uVar12 = 0;
  }
  uVar12 = uVar12 + (0xfffffffe < uVar11);
  uVar14 = 0x3fffff;
  if (uVar13 == 1) {
    uVar14 = 0x7fffff;
  }
  dVar24 = (double)CONCAT44(uVar12 >> 1,
                            ((uint)((uVar12 & 1) != 0) << 0x1f | uVar11 + 1 >> 1) &
                            ~(uint)(uVar6 == 0x34));
  dVar22 = INFINITY;
  if ((int)uVar4 < -0x41b) {
    dVar24 = 0.0;
  }
  dVar25 = (double)((ulonglong)(uVar13 * 0x100000 + 0x3ff00000) << 0x20);
  if (0x417 < (int)uVar4) {
    dVar25 = dVar22;
  }
  if (-999 < (int)uVar4) {
    dVar24 = (double)((ulonglong)(uVar15 * -0x100000 + 0x3ff00000) << 0x20);
  }
  if ((int)uVar4 < 0x18) {
    dVar25 = dVar24;
  }
  dVar24 = adStack_110[uVar17 + 1];
  uVar6 = uVar17;
  do {
    if (uVar6 != 0) {
      puVar7 = local_29c;
      pdVar9 = adStack_110 + uVar6;
      uVar11 = uVar6;
      do {
        puVar7 = puVar7 + 1;
        uVar11 = uVar11 - 1;
        dVar23 = (double)VectorSignedToFloat((int)(longlong)(dVar24 * 5.9604644775390625e-08),
                                             (byte)(in_fpscr >> 0x16) & 3);
        dVar21 = dVar24 + dVar23 * -16777216.0;
        dVar24 = *pdVar9;
        pdVar9 = pdVar9 + -1;
        dVar24 = dVar24 + dVar23;
        *puVar7 = (uint)(longlong)dVar21;
      } while (uVar11 != 0);
    }
    uVar11 = FUN_004061d0(uVar13);
    uVar20 = FUN_00417028();
    dVar24 = (double)CONCAT44(extraout_s1,uVar11) + (double)CONCAT44(extraout_s1_00,uVar20) * -8.0;
    uVar11 = (uint)(longlong)dVar24;
    dVar21 = (double)VectorSignedToFloat(uVar11,(byte)(in_fpscr >> 0x16) & 3);
    dVar24 = dVar24 - dVar21;
    if ((int)local_29c[0] < 0x19) {
      if (uVar13 == 0) {
        iVar5 = (int)local_29c[uVar6] >> 0x17;
        goto joined_r0x00405d9e;
      }
      uVar12 = in_fpscr & 0xfffffff | (uint)(dVar24 < 0.5) << 0x1f;
      in_fpscr = uVar12 | (uint)NAN(dVar24) << 0x1c;
      if ((byte)(uVar12 >> 0x1f) == ((byte)(in_fpscr >> 0x1c) & 1)) {
        uVar11 = uVar11 + 1;
        if (uVar6 == 0) {
          dVar24 = 1.0 - dVar24;
          iVar5 = 2;
          goto LAB_00405df4;
        }
        iVar5 = 2;
        goto LAB_00405da4;
      }
      iVar5 = 0;
    }
    else {
      iVar5 = (int)local_29c[uVar6] >> (0x30 - uVar4 & 0xff);
      uVar11 = uVar11 + iVar5;
      uVar12 = local_29c[uVar6] - (iVar5 << (0x30 - uVar4 & 0xff));
      local_29c[uVar6] = uVar12;
      iVar5 = (int)uVar12 >> (0x2f - uVar4 & 0xff);
joined_r0x00405d9e:
      if (0 < iVar5) {
        uVar11 = uVar11 + 1;
LAB_00405da4:
        puVar7 = local_29c + 1;
        bVar19 = false;
        uVar12 = uVar6;
        do {
          while (bVar19) {
            iVar18 = 0xffffff;
LAB_00405db0:
            *puVar7 = iVar18 - *puVar7;
            bVar19 = true;
            bVar2 = false;
            puVar7 = puVar7 + 1;
            uVar12 = uVar12 - 1;
            if (uVar12 == 0) goto LAB_00405dd6;
          }
          if (*puVar7 != 0) {
            iVar18 = 0x1000000;
            goto LAB_00405db0;
          }
          bVar19 = false;
          bVar2 = true;
          puVar7 = puVar7 + 1;
          uVar12 = uVar12 - 1;
        } while (uVar12 != 0);
LAB_00405dd6:
        if (0x18 < (int)local_29c[0]) {
          local_29c[uVar6] = local_29c[uVar6] & uVar14;
        }
        if (iVar5 == 2) {
          dVar21 = 1.0 - dVar24;
          iVar5 = 2;
          dVar24 = dVar21 - dVar25;
          if (bVar2) {
            dVar24 = dVar21;
          }
        }
      }
    }
LAB_00405df4:
    in_fpscr = in_fpscr & 0xfffffff;
    if (dVar24 != 0.0) {
      uVar3 = FUN_004061d0(uVar15);
      dVar24 = (double)CONCAT44(extraout_s1_01,uVar3);
      uVar3 = in_fpscr & 0xfffffff | (uint)(dVar24 < 16777216.0) << 0x1f;
      in_fpscr = uVar3 | (uint)NAN(dVar24) << 0x1c;
      if ((byte)(uVar3 >> 0x1f) == ((byte)(in_fpscr >> 0x1c) & 1)) {
        uVar3 = (uint)(longlong)(dVar24 * 5.9604644775390625e-08);
        dVar25 = (double)VectorSignedToFloat(uVar3,(byte)(in_fpscr >> 0x16) & 3);
        local_29c[uVar6 + 2] = uVar3;
        local_29c[uVar6 + 1] = (uint)(longlong)(dVar24 + dVar25 * -16777216.0);
        uVar6 = uVar6 + 1;
        uVar13 = local_29c[0];
      }
      else {
        local_29c[uVar6 + 1] = (uint)(longlong)dVar24;
      }
      goto joined_r0x00405f44;
    }
    if ((int)uVar17 < (int)uVar6) {
      uVar8 = 0;
      uVar12 = uVar6;
      do {
        puVar7 = local_29c + uVar12;
        uVar12 = uVar12 - 1;
        uVar8 = uVar8 | *puVar7;
      } while ((int)uVar17 < (int)uVar12);
      if (uVar8 != 0) break;
    }
    uVar11 = uVar6;
    uVar13 = uVar17;
    do {
      uVar12 = uVar11;
      puVar7 = local_29c + uVar13;
      uVar11 = uVar12 + 1;
      uVar13 = uVar13 - 1;
    } while (*puVar7 == 0);
    pdVar9 = adStack_250 + param_4 + uVar6 + 1;
    do {
      uVar13 = uVar6 + 1;
      dVar24 = 0.0;
      dVar21 = (double)VectorSignedToFloat(*(undefined4 *)(&DAT_0042c320 + uVar13 * 4 + uVar3 * 4),
                                           (byte)(in_fpscr >> 0x16) & 3);
      adStack_250[uVar6 + param_4 + 1] = dVar21;
      pdVar10 = pdVar9;
      pdVar16 = param_1;
      iVar5 = param_4;
      do {
        dVar23 = *pdVar16;
        pdVar16 = pdVar16 + 1;
        iVar5 = iVar5 + -1;
        dVar21 = *pdVar10;
        pdVar10 = pdVar10 + -1;
        dVar24 = dVar24 + dVar23 * dVar21;
      } while (iVar5 != 0);
      pdVar9 = pdVar9 + 1;
      adStack_110[uVar6 + 2] = dVar24;
      uVar6 = uVar13;
    } while (uVar13 < uVar11);
    uVar13 = local_29c[0] - 0x18;
    dVar24 = adStack_110[uVar12 + 2];
    uVar6 = uVar11;
  } while( true );
  do {
    puVar7 = local_29c + uVar6;
    uVar6 = uVar6 - 1;
    uVar13 = uVar13 - 0x18;
  } while (*puVar7 == 0);
joined_r0x00405f44:
  if ((int)uVar13 < 0) {
    if (0xfffffc01 < uVar13) {
      dVar22 = (double)((ulonglong)(uVar13 * 0x100000 + 0x3ff00000) << 0x20);
      goto LAB_00405fe4;
    }
    dVar22 = 0.0;
    if (uVar13 < 0xfffffbcd) goto LAB_00405fe4;
    iVar18 = -0x3fe - uVar13;
    if ((int)-uVar13 < (int)(-0x3fe - uVar13)) {
      iVar18 = -uVar13;
    }
    uVar3 = iVar18 - 1U & 0x3f;
    uVar4 = uVar3 - 0x20;
    uVar13 = 0x100000 << (0x20 - uVar3 & 0xff);
    if (-1 < (int)uVar4) {
      uVar13 = 0x100000 >> (uVar4 & 0xff);
    }
    uVar15 = 0x100000 >> uVar3;
    if (-1 < (int)uVar4) {
      uVar15 = 0;
    }
    uVar15 = uVar15 + (0xfffffffe < uVar13);
    uVar4 = uVar15 >> 1;
    uVar3 = ((uint)((uVar15 & 1) != 0) << 0x1f | uVar13 + 1 >> 1) & ~(uint)(uVar3 == 0x34);
  }
  else {
    uVar3 = 0;
    if (uVar13 >> 10 != 0) goto LAB_00405fe4;
    uVar4 = uVar13 * 0x100000 + 0x3ff00000;
  }
  dVar22 = (double)CONCAT44(uVar4,uVar3);
LAB_00405fe4:
  if (-1 < (int)uVar6) {
    pdVar10 = adStack_110 + uVar6 + 1;
    pdVar9 = pdVar10;
    uVar3 = uVar6;
    do {
      bVar19 = uVar3 != 0;
      dVar24 = (double)VectorSignedToFloat(local_29c[uVar3 + 1],(byte)(in_fpscr >> 0x16) & 3);
      dVar24 = dVar22 * dVar24;
      dVar22 = dVar22 * 5.9604644775390625e-08;
      *pdVar9 = dVar24;
      pdVar9 = pdVar9 + -1;
      uVar3 = uVar3 - 1;
    } while (bVar19);
    uVar3 = uVar6;
    do {
      uVar13 = uVar6 - uVar3;
      dVar22 = 0.0;
      uVar4 = uVar13;
      if ((int)uVar17 < (int)uVar13) {
        uVar4 = uVar17;
      }
      if (-1 < (int)uVar4) {
        iVar18 = uVar4 + 1;
        pdVar16 = (double *)&DAT_0042cde8;
        pdVar9 = pdVar10;
        do {
          dVar24 = *pdVar9;
          pdVar9 = pdVar9 + 1;
          iVar18 = iVar18 + -1;
          dVar25 = *pdVar16;
          pdVar16 = pdVar16 + 1;
          dVar22 = dVar22 + dVar25 * dVar24;
        } while (iVar18 != 0);
      }
      pdVar10 = pdVar10 + -1;
      adStack_1b0[uVar13 + 1] = dVar22;
      bVar19 = 0 < (int)uVar3;
      uVar3 = uVar3 - 1;
    } while (bVar19);
  }
  if (param_5 - 1U < 2) {
    dVar22 = 0.0;
    if (-1 < (int)uVar6) {
      iVar18 = uVar6 + 1;
      pdVar9 = adStack_1b0 + uVar6 + 1;
      do {
        dVar24 = *pdVar9;
        pdVar9 = pdVar9 + -1;
        iVar18 = iVar18 + -1;
        dVar22 = dVar22 + dVar24;
      } while (iVar18 != 0);
    }
    dVar24 = -dVar22;
    if (iVar5 == 0) {
      dVar24 = dVar22;
    }
    adStack_1b0[1] = adStack_1b0[1] - dVar22;
    *param_2 = dVar24;
    if (0 < (int)uVar6) {
      pdVar9 = adStack_1b0 + 2;
      do {
        dVar22 = *pdVar9;
        pdVar9 = pdVar9 + 1;
        uVar6 = uVar6 - 1;
        adStack_1b0[1] = adStack_1b0[1] + dVar22;
      } while (uVar6 != 0);
    }
    dVar22 = -adStack_1b0[1];
    if (iVar5 == 0) {
      dVar22 = adStack_1b0[1];
    }
    param_2[1] = dVar22;
  }
  else {
    dVar22 = 0.0;
    if (param_5 == 0) {
      if (-1 < (int)uVar6) {
        iVar18 = uVar6 + 1;
        pdVar9 = adStack_1b0 + uVar6 + 1;
        do {
          dVar24 = *pdVar9;
          pdVar9 = pdVar9 + -1;
          iVar18 = iVar18 + -1;
          dVar22 = dVar22 + dVar24;
        } while (iVar18 != 0);
      }
      dVar24 = -dVar22;
      if (iVar5 == 0) {
        dVar24 = dVar22;
      }
      *param_2 = dVar24;
    }
    else {
      if (0 < (int)uVar6) {
        uVar4 = uVar6 + 1;
        pdVar10 = adStack_1b0 + uVar6 + 1;
        pdVar16 = adStack_1b0 + uVar6;
        uVar3 = uVar4;
        pdVar9 = pdVar16;
        dVar24 = *pdVar10;
        do {
          uVar3 = uVar3 - 1;
          dVar25 = *pdVar9 + dVar24;
          pdVar9[1] = dVar24 + (*pdVar9 - dVar25);
          *pdVar9 = dVar25;
          pdVar9 = pdVar9 + -1;
          dVar24 = dVar25;
        } while (1 < uVar3);
        if (uVar6 != 1) {
          uVar3 = uVar4;
          dVar22 = *pdVar10;
          do {
            uVar3 = uVar3 - 1;
            dVar24 = *pdVar16 + dVar22;
            pdVar16[1] = dVar22 + (*pdVar16 - dVar24);
            *pdVar16 = dVar24;
            pdVar16 = pdVar16 + -1;
            dVar22 = dVar24;
          } while (2 < uVar3);
          dVar22 = 0.0;
          do {
            dVar24 = *pdVar10;
            uVar4 = uVar4 - 1;
            pdVar10 = pdVar10 + -1;
            dVar22 = dVar22 + dVar24;
          } while (2 < uVar4);
        }
      }
      if (iVar5 != 0) {
        adStack_1b0[1] = -adStack_1b0[1];
        dVar22 = -dVar22;
        adStack_1b0[2] = -adStack_1b0[2];
      }
      *param_2 = adStack_1b0[1];
      param_2[1] = adStack_1b0[2];
      param_2[2] = dVar22;
    }
  }
  return uVar11 & 7;
}

