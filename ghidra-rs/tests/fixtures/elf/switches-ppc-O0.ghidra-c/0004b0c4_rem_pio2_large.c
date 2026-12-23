
i32 rem_pio2_large(i32 e0,i32 nx,usize prec)

{
  uint uVar1;
  int iVar2;
  bool bVar3;
  bool bVar4;
  int *piVar5;
  double *pdVar6;
  longlong lVar7;
  int iVar8;
  int iVar9;
  longlong lVar10;
  int iVar12;
  longlong lVar11;
  uint uVar13;
  ulonglong in_r6;
  int in__r7;
  ulonglong uVar14;
  longlong lVar15;
  longlong lVar16;
  ulonglong uVar17;
  int iVar18;
  uint uVar20;
  ulonglong uVar19;
  short sVar23;
  longlong lVar21;
  double *pdVar22;
  int n;
  longlong lVar24;
  int iVar25;
  uint uVar26;
  ulonglong uVar27;
  ulonglong uVar28;
  ulonglong uVar29;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar30;
  byte in_cr3;
  byte bVar31;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  ulonglong uVar32;
  ulonglong uVar33;
  ulonglong uVar34;
  ulonglong uVar35;
  double dVar36;
  double dVar37;
  double dVar38;
  double dVar39;
  double dVar40;
  double dVar41;
  double dVar42;
  double dVar43;
  double dVar44;
  double dVar45;
  double dVar46;
  double dVar47;
  undefined1 uStack00000000;
  f64 in_stack_fffffc78;
  double local_1e0 [21];
  double adStack_138 [19];
  uint local_9c;
  
                    /* Unresolved local var: i32[20] iq@[???]
                       Unresolved local var: f64[20] f@[???]
                       Unresolved local var: f64[20] fq@[???]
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
  uVar35 = ZEXT48(&uStack00000000);
  local_9c = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
             (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
             (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
             | (uint)(in_cr7 & 0xf);
  sVar23 = (short)prec + -3;
  uVar20 = (uint)sVar23;
  uVar1 = *(uint *)(__anon_637538256 + in__r7 * 4);
  uVar27 = (ulonglong)uVar1;
  lVar15 = (longlong)((int)uVar20 / 0x18 + ((int)uVar20 >> 0x1f)) + (ulonglong)(uVar20 >> 0x1f);
  uVar19 = ((int)(short)(sVar23 + (short)lVar15 * -0x18) >> 0xf) + lVar15;
  uVar19 = uVar19 & ~(longlong)((int)uVar19 >> 0x1f);
  uVar29 = uVar19 * -0x18 + (ulonglong)prec;
  lVar15 = (uVar19 & 0x3fffffff) * 4;
  if (-1 < (longlong)(uVar27 + (in_r6 - 1))) {
    lVar21 = uVar27 + in_r6;
    lVar10 = uVar19 - (in_r6 - 1);
    lVar16 = uVar35 - 0x288;
    lVar24 = ZEXT48(__anon_637539644) + lVar15 + (in_r6 & 0x3fffffff) * -4;
    do {
      if ((int)lVar10 < 0) {
        dVar37 = 0.0;
      }
      else {
        dVar37 = (double)CONCAT44(0x43300000,*(uint *)((int)lVar24 + 4) ^ 0x80000000) -
                 4503601774854144.0;
      }
      *(double *)((int)lVar16 + 8) = dVar37;
      lVar16 = lVar16 + 8;
      lVar10 = lVar10 + 1;
      lVar21 = lVar21 + -1;
      lVar24 = lVar24 + 4;
    } while (lVar21 != 0);
  }
  lVar24 = uVar35 - 0x280;
  uVar28 = uVar29 - 0x18;
  uVar19 = 0;
  lVar10 = uVar35 - 0x140;
  do {
    lVar21 = (uVar19 & 0x1fffffff) * 8;
    lVar16 = lVar24 + (in_r6 & 0x1fffffff) * 8 + lVar21;
    uVar32 = in_r6;
    dVar37 = 0.0;
    pdVar22 = (double *)(e0 + -8);
    do {
      lVar16 = lVar16 + -8;
      pdVar22 = pdVar22 + 1;
      dVar37 = dVar37 + *pdVar22 * *(double *)lVar16;
      uVar32 = uVar32 - 1;
    } while (uVar32 != 0);
    uVar32 = uVar19 & 0xffffffff;
    uVar19 = uVar19 + 1;
    iVar25 = (int)lVar10;
    *(double *)(iVar25 + (int)lVar21) = dVar37;
  } while (uVar32 != (uVar27 & ~(longlong)((int)uVar1 >> 0x1f)));
  iVar18 = (int)uVar29;
  n = (int)(0x18 - uVar29);
  iVar9 = n;
  if (-0x3e6 - iVar18 <= n) {
    iVar9 = -0x3e6 - iVar18;
  }
  uVar20 = iVar9 - 1U & 0x3f;
  uVar19 = (ulonglong)(0x100000 << (0x20 - uVar20 & 0x3f) | 0x100000U >> (uVar20 - 0x20 & 0x3f));
  uVar26 = (0x100000U >> uVar20) + (uint)(0xfffffffffffffffe < uVar19);
  dVar37 = (double)CONCAT44(uVar26 >> 1,
                            (uVar26 * -0x80000000 | (uint)((uVar19 + 1 & 0xffffffff) >> 1)) &
                            ~(uint)(uVar20 == 0x34));
  if (iVar18 < 0x418) {
    dVar47 = (double)((ulonglong)((int)((uVar28 & 0xffffffff) << 0x14) + 0x3ff00000) << 0x20);
  }
  else {
    dVar47 = INFINITY;
  }
  if (iVar18 < -0x41b) {
    dVar37 = 0.0;
  }
  if (-999 < iVar18) {
    dVar37 = (double)((ulonglong)(0x3ff00000 - (int)((0x18 - uVar29 & 0xffffffff) << 0x14)) << 0x20)
    ;
  }
  bVar30 = (0x18 < iVar18) << 2;
  if (0x17 < iVar18) {
    dVar37 = dVar47;
  }
  if ((uVar28 & 0xffffffff) == 1) {
    uVar20 = 0x7f0000;
  }
  else {
    uVar20 = 0x3f0000;
  }
  dVar47 = 0.125;
  dVar45 = 4503601774854144.0;
  dVar44 = 1.0;
  dVar43 = 0.0;
  dVar42 = 0.5;
  dVar41 = 5.9604644775390625e-08;
  dVar46 = -8.0;
  dVar40 = -16777216.0;
  lVar21 = uVar35 - 0x2d0;
  bVar31 = ((uVar28 & 0xffffffff) == 0) << 1;
  lVar16 = ((ulonglong)uVar1 & 0x1fffffff) << 3;
  dVar38 = *(double *)(iVar25 + (int)lVar16);
  uVar32 = uVar27;
  uVar19 = uVar27;
  do {
    if (uVar19 != 0) {
      lVar16 = lVar10 + lVar16;
      lVar7 = uVar35 - 0x2d4;
      uVar33 = uVar32;
      do {
        lVar16 = lVar16 + -8;
        dVar36 = (double)CONCAT44(0x43300000,(int)(dVar38 * dVar41) ^ 0x80000000) - dVar45;
        dVar39 = dVar38 + dVar36 * dVar40;
        dVar38 = *(double *)lVar16 + dVar36;
        lVar7 = lVar7 + 4;
        *(int *)lVar7 = (int)dVar39;
        uVar33 = uVar33 - 1;
      } while (uVar33 != 0);
    }
    ldexp__func_29(in_stack_fffffc78,(i32)uVar28);
    dVar36 = dVar38 * dVar47;
    floor((f64)dVar36);
    dVar38 = dVar38 + dVar36 * dVar46;
    uVar26 = (uint)dVar38;
    dVar38 = dVar38 - ((double)CONCAT44(0x43300000,uVar26 ^ 0x80000000) - dVar45);
    iVar9 = (int)lVar21;
    if ((bool)(bVar30 >> 2 & 1)) {
      iVar12 = iVar9 + (int)((uVar32 & 0xffffffff) << 2);
      iVar8 = *(int *)(iVar12 + -4);
      iVar2 = iVar8 >> (0x30U - iVar18 & 0x3f);
      uVar26 = iVar2 + uVar26;
      iVar8 = iVar8 - (iVar2 << (0x30U - iVar18 & 0x3f));
      *(int *)(iVar12 + -4) = iVar8;
      iVar8 = iVar8 >> (0x2fU - iVar18 & 0x3f);
joined_r0x0004b578:
      if (0 < iVar8) {
        uVar26 = uVar26 + 1;
LAB_0004b580:
        bVar3 = false;
        lVar16 = uVar35 - 0x2d4;
        uVar19 = uVar32;
        do {
          while( true ) {
            lVar16 = lVar16 + 4;
            iVar2 = *(int *)lVar16;
            iVar12 = 0xffffff;
            if ((bVar3) || (iVar12 = 0x1000000, iVar2 != 0)) break;
            bVar3 = false;
            bVar4 = true;
            uVar19 = uVar19 - 1;
            if (uVar19 == 0) goto LAB_0004b5cc;
          }
          bVar3 = true;
          *(int *)lVar16 = iVar12 - iVar2;
          bVar4 = false;
          uVar19 = uVar19 - 1;
        } while (uVar19 != 0);
LAB_0004b5cc:
        if ((bool)(bVar30 >> 2 & 1)) {
          iVar2 = iVar9 + (int)((uVar32 & 0xffffffff) << 2);
          *(uint *)(iVar2 + -4) = *(uint *)(iVar2 + -4) & (uVar20 | 0xffff);
        }
        if (iVar8 == 2) {
          dVar38 = dVar44 - dVar38;
          if (!bVar4) {
            dVar38 = dVar38 - dVar37;
          }
          iVar8 = 2;
        }
      }
    }
    else {
      if ((bool)(bVar31 >> 1 & 1)) {
        iVar8 = *(int *)(iVar9 + (int)((uVar32 & 0xffffffff) << 2) + -4) >> 0x17;
        goto joined_r0x0004b578;
      }
      iVar8 = 0;
      if (dVar42 <= dVar38) {
        uVar26 = uVar26 + 1;
        iVar8 = 2;
        if (uVar19 == 0) {
          dVar38 = dVar44 - dVar38;
          goto LAB_0004b5ec;
        }
        goto LAB_0004b580;
      }
    }
LAB_0004b5ec:
    if (dVar38 != dVar43) {
      ldexp__func_29(in_stack_fffffc78,n);
      if (16777216.0 <= dVar38) {
        uVar19 = uVar32 & 0xffffffff;
        uVar32 = uVar32 + 1;
        uVar28 = uVar29 & 0xffffffff;
        piVar5 = (int *)((int)(uVar19 << 2) + iVar9);
        *piVar5 = (int)(dVar38 + ((double)CONCAT44(0x43300000,
                                                   (int)(dVar38 * 5.9604644775390625e-08) ^
                                                   0x80000000) - 4503601774854144.0) * -16777216.0);
        piVar5[1] = (int)(dVar38 * 5.9604644775390625e-08);
      }
      else {
        *(int *)(iVar9 + (int)((uVar32 & 0xffffffff) << 2)) = (int)dVar38;
      }
      goto LAB_0004b7d4;
    }
    if ((int)uVar1 < (int)uVar32) {
      lVar7 = (uVar32 & 0x3fffffff) * 4;
      lVar11 = -uVar1 + uVar32;
      lVar16 = lVar21 + lVar7;
      uVar13 = 0;
      do {
        lVar16 = lVar16 + -4;
        uVar13 = *(uint *)lVar16 | uVar13;
        lVar11 = lVar11 + -1;
      } while (lVar11 != 0);
      if (uVar13 != 0) break;
    }
    lVar7 = 0;
    lVar16 = lVar21 + ((ulonglong)uVar1 & 0x3fffffff) * 4;
    do {
      lVar16 = lVar16 + -4;
      lVar7 = lVar7 + 1;
    } while (*(int *)lVar16 == 0);
    uVar33 = lVar7 + uVar32;
    uVar14 = 0;
    uVar19 = uVar32;
    do {
      lVar16 = lVar24 + (in_r6 + uVar32 & 0x1fffffff) * 8 + 8 + (uVar14 & 0x1fffffff) * 8;
      uVar17 = uVar19 + 1;
      *(double *)((int)lVar24 + (int)((uVar19 + in_r6 & 0xffffffff) << 3)) =
           (double)CONCAT44(0x43300000,
                            *(uint *)((int)lVar15 + 0x1323c + (int)((uVar19 & 0xffffffff) << 2)) ^
                            0x80000000) - dVar45;
      uVar34 = in_r6;
      dVar38 = dVar43;
      pdVar22 = (double *)(e0 + -8);
      do {
        lVar16 = lVar16 + -8;
        pdVar22 = pdVar22 + 1;
        dVar38 = dVar38 + *pdVar22 * *(double *)lVar16;
        uVar34 = uVar34 - 1;
      } while (uVar34 != 0);
      uVar14 = uVar14 + 1;
      *(double *)((int)adStack_138 + (int)((uVar19 & 0xffffffff) << 3)) = dVar38;
      uVar19 = uVar17;
    } while ((uVar17 & 0xffffffff) < (uVar33 & 0xffffffff));
    lVar16 = (uVar33 & 0x1fffffff) << 3;
    dVar38 = *(double *)(iVar25 + (int)lVar16);
    uVar19 = uVar33 & 0xffffffff;
    uVar32 = uVar33;
  } while( true );
  lVar7 = lVar21 + lVar7;
  do {
    lVar7 = lVar7 + -4;
    uVar28 = uVar28 - 0x18;
    uVar32 = uVar32 - 1;
  } while (*(int *)lVar7 == 0);
LAB_0004b7d4:
                    /* Unresolved local var: u64 mantissa_mask@[???]
                       Unresolved local var: u64 repr@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
  iVar25 = (int)uVar32;
  if ((int)uVar28 < 0) {
    iVar18 = (int)-uVar28;
    if ((uVar28 & 0xffffffff) < 0xfffffc02) {
                    /* Unresolved local var: u6 shift@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: bool exact_tie@[???] */
      if ((uVar28 & 0xffffffff) < 0xfffffbcd) {
        dVar37 = 0.0;
      }
      else {
        iVar9 = -0x3fe - (int)uVar28;
        if (iVar9 <= iVar18) {
          iVar18 = iVar9;
        }
        uVar20 = iVar18 - 1U & 0x3f;
        uVar19 = (ulonglong)
                 (0x100000 << (0x20 - uVar20 & 0x3f) | 0x100000U >> (uVar20 - 0x20 & 0x3f));
        uVar13 = (0x100000U >> uVar20) + (uint)(0xfffffffffffffffe < uVar19);
        dVar37 = (double)CONCAT44(uVar13 >> 1,
                                  (uVar13 * -0x80000000 | (uint)((uVar19 + 1 & 0xffffffff) >> 1)) &
                                  ~(uint)(uVar20 == 0x34));
      }
    }
    else {
      dVar37 = (double)((ulonglong)(0x3ff00000 - (int)((-uVar28 & 0xffffffff) << 0x14)) << 0x20);
    }
  }
  else if ((uVar28 & 0xffffffff) < 0x400) {
    dVar37 = (double)((ulonglong)((int)((uVar28 & 0xffffffff) << 0x14) + 0x3ff00000) << 0x20);
  }
  else {
    dVar37 = INFINITY;
  }
  if (-1 < iVar25) {
    lVar16 = (uVar32 & 0x1fffffff) * 8;
    lVar7 = uVar32 + 1;
    lVar15 = (uVar32 & 0x3fffffff) * 4 + lVar21 + 4;
    lVar24 = lVar16 + lVar10 + 8;
    do {
      lVar15 = lVar15 + -4;
      lVar24 = lVar24 + -8;
      *(double *)lVar24 =
           dVar37 * ((double)CONCAT44(0x43300000,*(uint *)lVar15 ^ 0x80000000) - 4503601774854144.0)
      ;
      dVar37 = dVar37 * 5.9604644775390625e-08;
      lVar7 = lVar7 + -1;
    } while (lVar7 != 0);
    uVar29 = 0;
    uVar19 = uVar32;
    do {
      uVar33 = uVar32 - uVar19;
      uVar28 = uVar27;
      if ((int)uVar33 <= (int)uVar1) {
        uVar28 = uVar33;
      }
      dVar37 = 0.0;
      if (-1 < (int)uVar28) {
        lVar24 = uVar28 + 1;
        lVar15 = lVar10 + lVar16 + -8 + (uVar29 & 0x1fffffff) * -8;
        pdVar22 = (double *)&UNK_00011870;
        do {
          lVar15 = lVar15 + 8;
          pdVar22 = pdVar22 + 1;
          dVar37 = dVar37 + *pdVar22 * *(double *)lVar15;
          lVar24 = lVar24 + -1;
        } while (lVar24 != 0);
      }
      iVar18 = (int)uVar19;
      uVar19 = uVar19 - 1;
      uVar29 = uVar29 + 1;
      *(double *)((int)local_1e0 + (int)((uVar33 & 0xffffffff) << 3)) = dVar37;
    } while (0 < iVar18);
  }
  if (in__r7 - 1U < 2) {
    dVar37 = 0.0;
    if (-1 < iVar25) {
      lVar24 = uVar32 + 1;
      lVar15 = (uVar32 & 0x1fffffff) * 8 + uVar35 + -0x1d8;
      do {
        lVar15 = lVar15 + -8;
        dVar37 = dVar37 + *(double *)lVar15;
        lVar24 = lVar24 + -1;
      } while (lVar24 != 0);
    }
    dVar47 = dVar37;
    if (iVar8 != 0) {
      dVar47 = -dVar37;
    }
    *(double *)nx = dVar47;
    local_1e0[0] = local_1e0[0] - dVar37;
    if (0 < iVar25) {
      lVar15 = uVar35 - 0x1e0;
      do {
        lVar15 = lVar15 + 8;
        local_1e0[0] = local_1e0[0] + *(double *)lVar15;
        uVar32 = uVar32 - 1;
      } while (uVar32 != 0);
    }
    if (iVar8 != 0) {
      local_1e0[0] = -local_1e0[0];
    }
    *(double *)(nx + 8) = local_1e0[0];
    goto LAB_0004bbb8;
  }
  if (in__r7 == 0) {
    dVar37 = 0.0;
    if (-1 < iVar25) {
      lVar24 = uVar32 + 1;
      lVar15 = (uVar32 & 0x1fffffff) * 8 + uVar35 + -0x1d8;
      do {
        lVar15 = lVar15 + -8;
        dVar37 = dVar37 + *(double *)lVar15;
        lVar24 = lVar24 + -1;
      } while (lVar24 != 0);
    }
    if (iVar8 != 0) {
      dVar37 = -dVar37;
    }
    *(double *)nx = dVar37;
    goto LAB_0004bbb8;
  }
  if (iVar25 < 1) {
LAB_0004bb1c:
    dVar37 = 0.0;
  }
  else {
    lVar24 = (uVar32 & 0x1fffffff) * 8;
    lVar10 = uVar35 - 0x1e0;
    pdVar22 = (double *)(lVar24 + lVar10);
    lVar15 = lVar24 + lVar10;
    uVar35 = uVar32;
    dVar37 = *pdVar22;
    do {
      pdVar6 = (double *)(lVar15 + -8);
      dVar47 = *pdVar6;
      dVar45 = dVar47 + dVar37;
      *(double *)lVar15 = dVar37 + (dVar47 - dVar45);
      *pdVar6 = dVar45;
      uVar35 = uVar35 - 1;
      lVar15 = lVar15 + -8;
      dVar37 = dVar45;
    } while (uVar35 != 0);
    if ((uVar32 & 0xffffffff) == 1) goto LAB_0004bb1c;
    lVar21 = uVar32 - 1;
    lVar15 = lVar10 + lVar24;
    lVar16 = lVar21;
    dVar37 = *pdVar22;
    do {
      pdVar22 = (double *)(lVar15 + -8);
      dVar47 = *pdVar22;
      dVar45 = dVar47 + dVar37;
      *(double *)lVar15 = dVar37 + (dVar47 - dVar45);
      *pdVar22 = dVar45;
      lVar16 = lVar16 + -1;
      lVar15 = lVar15 + -8;
      dVar37 = dVar45;
    } while (lVar16 != 0);
    dVar37 = 0.0;
    lVar15 = lVar10 + lVar24 + 8;
    do {
      lVar15 = lVar15 + -8;
      dVar37 = dVar37 + *(double *)lVar15;
      lVar21 = lVar21 + -1;
    } while (lVar21 != 0);
  }
  if (iVar8 == 0) {
    *(double *)nx = local_1e0[0];
    *(double *)(nx + 8) = local_1e0[1];
  }
  else {
    *(double *)nx = -local_1e0[0];
    dVar37 = -dVar37;
    *(double *)(nx + 8) = -local_1e0[1];
  }
  *(double *)(nx + 0x10) = dVar37;
LAB_0004bbb8:
  return uVar26 & 7;
}

