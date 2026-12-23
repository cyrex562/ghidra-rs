
/* WARNING: Type propagation algorithm not settling */

int __cdecl rem_pio2_large(__const_f64 param_1,__f64 param_2,int param_3,int param_4,uint param_5)

{
  double *pdVar1;
  uint uVar2;
  bool bVar3;
  int iVar4;
  double *pdVar5;
  uint *puVar6;
  uint uVar7;
  double *pdVar8;
  byte bVar9;
  byte bVar10;
  double *in_ECX;
  uint uVar11;
  ushort uVar12;
  double *in_EDX;
  uint uVar13;
  double *pdVar14;
  int iVar15;
  uint uVar16;
  uint uVar17;
  double *pdVar18;
  undefined1 *puVar19;
  uint uVar20;
  bool bVar21;
  double dVar22;
  double dVar23;
  double dVar24;
  double in_stack_fffffd30;
  int in_stack_fffffd38;
  uint auStack_274 [21];
  undefined4 local_220;
  int iStack_21c;
  undefined4 uStack_218;
  undefined4 uStack_214;
  uint local_210;
  uint uStack_20c;
  undefined4 uStack_208;
  undefined4 uStack_204;
  double adStack_200 [20];
  double adStack_160 [20];
  undefined1 local_c0 [8];
  double local_b8 [21];
  
  iVar4 = (int)(short)((short)param_1.ptr + -3) / 0x18;
  uVar11 = 0;
  uVar13 = ((int)(short)((short)param_1.ptr + -3 + (short)iVar4 * -0x18) >> 0xf) + iVar4;
  if ((short)uVar13 < 1) {
    uVar13 = 0;
  }
  uVar13 = uVar13 & 0xffff;
  uVar2 = *(uint *)(&DAT_00438e20 + (int)param_2.ptr * 4);
  if (-1 < (int)(uVar2 + (param_1.len - 1))) {
    iVar15 = uVar13 - (param_1.len - 1);
    iVar4 = uVar2 + param_1.len;
    pdVar8 = local_b8;
    do {
      if (iVar15 < 0) {
        dVar22 = 0.0;
      }
      else {
        dVar22 = (double)*(int *)(&DAT_00438e30 + iVar15 * 4);
      }
      *pdVar8 = dVar22;
      iVar15 = iVar15 + 1;
      pdVar8 = pdVar8 + 1;
      iVar4 = iVar4 + -1;
    } while (iVar4 != 0);
  }
  pdVar8 = param_1.ptr + uVar13 * -3 + -3;
  pdVar18 = param_1.ptr + uVar13 * -3;
  puVar19 = local_c0;
  uVar17 = 0;
  if (0 < (int)uVar2) {
    uVar17 = uVar2;
  }
  do {
    dVar22 = 0.0;
    pdVar5 = in_ECX;
    uVar16 = param_1.len;
    do {
      dVar24 = *pdVar5;
      pdVar5 = pdVar5 + 1;
      iVar4 = uVar16 * 8;
      uVar16 = uVar16 - 1;
      dVar22 = dVar22 + dVar24 * *(double *)(puVar19 + iVar4);
    } while (uVar16 != 0);
    puVar19 = puVar19 + 8;
    *(double *)((int)adStack_160 + uVar11 * 8 + 8) = dVar22;
    bVar21 = uVar11 != uVar17;
    uVar11 = uVar11 + 1;
  } while (bVar21);
  iVar4 = 0x18 - (int)pdVar18;
  if ((int)pdVar18 < -0x3e6) {
    uVar11 = 0;
  }
  else {
    uVar11 = iVar4 * -0x100000 + 0x3ff00000;
  }
  auStack_274[0] = 0;
  bVar9 = 0x30 - (char)pdVar18;
  iVar15 = -((int)pdVar18 + 0x3e6U);
  if (iVar4 < iVar15) {
    iVar15 = iVar4;
  }
  bVar10 = (char)iVar15 - 1;
  uVar12 = CONCAT11(bVar10,pdVar8 == (double *)0x1) & 0x3fff;
  uVar20 = 0x100000 >> (bVar10 & 0x1f);
  uVar16 = uVar20;
  uVar17 = 0U >> (bVar10 & 0x1f) | 0x100000 << 0x20 - (bVar10 & 0x1f);
  if ((bVar10 & 0x20) != 0) {
    uVar16 = 0;
    uVar17 = uVar20;
  }
  uVar16 = uVar16 + (0xfffffffe < uVar17);
  local_210 = (uVar17 + 1 >> 1 | uVar16 * -0x80000000) & ~(uint)((char)(uVar12 >> 8) == '4');
  uStack_20c = uVar16 >> 1;
  uStack_208 = 0;
  uStack_204 = 0;
  local_220 = 0;
  iStack_21c = (int)pdVar8 * 0x100000 + 0x3ff00000;
  uStack_218 = 0;
  uStack_214 = 0;
  dVar22 = *(double *)((int)adStack_160 + uVar2 * 8 + 8);
  uVar17 = uVar2;
  uVar16 = uVar2;
  if (uVar2 == 0) goto LAB_00407d60;
LAB_00407d10:
  puVar6 = auStack_274;
  uVar16 = uVar17;
  dVar24 = dVar22;
  do {
    puVar6 = puVar6 + 1;
    dVar22 = (double)(int)(dVar24 * 5.9604644775390625e-08) + adStack_160[uVar16];
    *puVar6 = (int)((double)(int)(dVar24 * 5.9604644775390625e-08) * -16777216.0 + dVar24);
    uVar16 = uVar16 - 1;
    dVar24 = dVar22;
  } while (uVar16 != 0);
  do {
    ldexp__func_38(in_stack_fffffd30,in_stack_fffffd38);
    in_stack_fffffd30 = dVar22 * 0.125;
    dVar24 = floor(in_stack_fffffd30);
    dVar22 = dVar24 * -8.0 + dVar22;
    uVar16 = (uint)dVar22;
    dVar22 = dVar22 - (double)(int)dVar22;
    if ((int)pdVar18 < 0x19) {
      if (pdVar8 == (double *)0x0) {
        iVar4 = (int)auStack_274[uVar17] >> 0x17;
        goto LAB_00407e27;
      }
      iVar4 = 0;
      if (0.5 <= dVar22) {
        uVar16 = uVar16 + 1;
        if (uVar17 == 0) {
          iVar4 = 2;
          dVar22 = 1.0 - dVar22;
          goto LAB_00407f54;
        }
        iVar4 = 2;
        goto LAB_00407e48;
      }
    }
    else {
      iVar4 = (int)auStack_274[uVar17] >> (bVar9 & 0x1f);
      uVar16 = uVar16 + iVar4;
      uVar20 = auStack_274[uVar17] - (iVar4 << (bVar9 & 0x1f));
      auStack_274[uVar17] = uVar20;
      iVar4 = (int)uVar20 >> (0x2fU - (char)pdVar18 & 0x1f);
LAB_00407e27:
      if (0 < iVar4) {
        uVar16 = uVar16 + 1;
LAB_00407e48:
        bVar21 = false;
        puVar6 = auStack_274 + 1;
        uVar20 = uVar17;
        do {
          while( true ) {
            iVar15 = 0xffffff;
            if ((bVar21) || (iVar15 = 0x1000000, *puVar6 != 0)) break;
            bVar21 = false;
            bVar3 = true;
            puVar6 = puVar6 + 1;
            uVar20 = uVar20 - 1;
            if (uVar20 == 0) goto LAB_00407e90;
          }
          bVar21 = true;
          bVar3 = false;
          *puVar6 = iVar15 - *puVar6;
          puVar6 = puVar6 + 1;
          uVar20 = uVar20 - 1;
        } while (uVar20 != 0);
LAB_00407e90:
        if (0x18 < (int)pdVar18) {
          auStack_274[uVar17] = auStack_274[uVar17] & ((uVar12 & 0xff) << 0x16 | 0x3fffff);
        }
        if (iVar4 == 2) {
          dVar22 = 1.0 - dVar22;
          if (bVar3) {
            iVar4 = 2;
          }
          else {
            if ((int)pdVar18 < 0x18) {
              dVar24 = (double)((ulonglong)uVar11 << 0x20);
              if (0xffffffca < (int)pdVar18 + 0x3e6U) {
                dVar24 = (double)CONCAT44(uStack_20c,local_210);
              }
            }
            else {
              dVar24 = INFINITY;
              if ((int)pdVar18 < 0x418) {
                dVar24 = (double)CONCAT44(iStack_21c,local_220);
              }
            }
            iVar4 = 2;
            dVar22 = dVar22 - dVar24;
          }
        }
      }
    }
LAB_00407f54:
    if ((dVar22 != 0.0) || (NAN(dVar22))) {
      ldexp__func_38(in_stack_fffffd30,in_stack_fffffd38);
      if (16777216.0 <= dVar22) {
        auStack_274[uVar17 + 1] =
             (int)((double)(int)(dVar22 * 5.9604644775390625e-08) * -16777216.0 + dVar22);
        auStack_274[uVar17 + 2] = (int)(dVar22 * 5.9604644775390625e-08);
        uVar17 = uVar17 + 1;
      }
      else {
        auStack_274[uVar17 + 1] = (int)dVar22;
        pdVar18 = pdVar8;
      }
      goto LAB_004080ad;
    }
    if ((int)uVar2 < (int)uVar17) {
      uVar7 = 0;
      uVar20 = uVar17;
      do {
        uVar7 = uVar7 | auStack_274[uVar20];
        uVar20 = uVar20 - 1;
      } while ((int)uVar2 < (int)uVar20);
      if (uVar7 != 0) break;
    }
    uVar16 = uVar17;
    uVar20 = uVar2;
    do {
      uVar16 = uVar16 + 1;
      puVar6 = auStack_274 + uVar20;
      uVar20 = uVar20 - 1;
    } while (*puVar6 == 0);
    pdVar5 = local_b8 + uVar17;
    do {
      uVar20 = uVar17 + 1;
      local_b8[uVar17 + param_1.len] = (double)*(int *)(&UNK_00438e34 + uVar17 * 4 + uVar13 * 4);
      dVar22 = 0.0;
      pdVar14 = in_ECX;
      uVar17 = param_1.len;
      do {
        dVar24 = *pdVar14;
        pdVar14 = pdVar14 + 1;
        pdVar1 = pdVar5 + uVar17;
        uVar17 = uVar17 - 1;
        dVar22 = dVar22 + dVar24 * *pdVar1;
      } while (uVar17 != 0);
      pdVar5 = pdVar5 + 1;
      *(double *)((int)adStack_160 + uVar20 * 8 + 8) = dVar22;
      uVar17 = uVar20;
    } while (uVar20 < uVar16);
    dVar22 = *(double *)((int)adStack_160 + uVar16 * 8 + 8);
    uVar17 = uVar16;
    if (uVar16 != 0) goto LAB_00407d10;
LAB_00407d60:
    uVar17 = uVar16;
  } while( true );
  do {
    pdVar8 = pdVar8 + -3;
    puVar6 = auStack_274 + uVar17;
    uVar17 = uVar17 - 1;
    pdVar18 = pdVar8;
  } while (*puVar6 == 0);
LAB_004080ad:
  if ((int)pdVar18 < 0) {
    if (pdVar18 < (double *)0xfffffc02) {
      dVar22 = 0.0;
      if ((double *)0xfffffbcc < pdVar18) {
        iVar15 = -0x3fe - (int)pdVar18;
        if (-(int)pdVar18 < -0x3fe - (int)pdVar18) {
          iVar15 = -(int)pdVar18;
        }
        bVar9 = (char)iVar15 - 1;
        uVar20 = 0x100000 >> (bVar9 & 0x1f);
        uVar13 = uVar20;
        uVar11 = 0U >> (bVar9 & 0x1f) | 0x100000 << 0x20 - (bVar9 & 0x1f);
        if ((bVar9 & 0x20) != 0) {
          uVar13 = 0;
          uVar11 = uVar20;
        }
        uVar13 = uVar13 + (0xfffffffe < uVar11);
        dVar22 = (double)CONCAT44(uVar13 >> 1,
                                  ~(uint)((bVar9 & 0x3f) == 0x34) &
                                  (uVar11 + 1 >> 1 | uVar13 * -0x80000000));
      }
    }
    else {
      dVar22 = (double)((ulonglong)((int)pdVar18 * 0x100000 + 0x3ff00000) << 0x20);
    }
  }
  else if (pdVar18 < (double *)0x400) {
    dVar22 = (double)((ulonglong)((int)pdVar18 * 0x100000 + 0x3ff00000) << 0x20);
  }
  else {
    dVar22 = INFINITY;
  }
  if (-1 < (int)uVar17) {
    iVar15 = uVar17 + 1;
    do {
      dVar24 = (double)(int)auStack_274[iVar15] * dVar22;
      dVar22 = dVar22 * 5.9604644775390625e-08;
      adStack_160[iVar15] = dVar24;
      iVar15 = iVar15 + -1;
    } while (iVar15 != 0);
    pdVar8 = (double *)((int)adStack_160 + uVar17 * 8 + 8);
    uVar11 = uVar17;
    do {
      uVar20 = uVar17 - uVar11;
      uVar13 = uVar20;
      if ((int)uVar2 < (int)uVar20) {
        uVar13 = uVar2;
      }
      if ((int)uVar13 < 0) {
        dVar22 = 0.0;
      }
      else {
        iVar15 = 0;
        dVar22 = 0.0;
        do {
          pdVar5 = (double *)(&DAT_004398f8 + iVar15);
          pdVar18 = pdVar8 + iVar15;
          iVar15 = iVar15 + 1;
          dVar22 = dVar22 + *pdVar5 * *pdVar18;
        } while (uVar13 + 1 != iVar15);
      }
      pdVar8 = pdVar8 + 0xffffffff;
      adStack_200[uVar20 + 1] = dVar22;
      bVar21 = 0 < (int)uVar11;
      uVar11 = uVar11 - 1;
    } while (bVar21);
  }
  if ((int)param_2.ptr - 1U < 2) {
    if ((int)uVar17 < 0) {
      dVar22 = 0.0;
    }
    else {
      iVar15 = uVar17 + 1;
      dVar22 = 0.0;
      do {
        dVar22 = dVar22 + adStack_200[iVar15];
        iVar15 = iVar15 + -1;
      } while (iVar15 != 0);
    }
    dVar24 = dVar22;
    if (iVar4 != 0) {
      dVar24 = -dVar22;
    }
    *in_EDX = dVar24;
    adStack_200[1] = adStack_200[1] - dVar22;
    if (0 < (int)uVar17) {
      pdVar8 = adStack_200 + 2;
      do {
        adStack_200[1] = adStack_200[1] + *pdVar8;
        pdVar8 = pdVar8 + 1;
        uVar17 = uVar17 - 1;
      } while (uVar17 != 0);
    }
    if (iVar4 != 0) {
      adStack_200[1] = -adStack_200[1];
    }
    in_EDX[1] = adStack_200[1];
  }
  else if (param_2.ptr == (double *)0x0) {
    if ((int)uVar17 < 0) {
      dVar22 = 0.0;
    }
    else {
      iVar15 = uVar17 + 1;
      dVar22 = 0.0;
      do {
        dVar22 = dVar22 + adStack_200[iVar15];
        iVar15 = iVar15 + -1;
      } while (iVar15 != 0);
    }
    if (iVar4 != 0) {
      dVar22 = -dVar22;
    }
    *in_EDX = dVar22;
  }
  else {
    dVar22 = 0.0;
    if (0 < (int)uVar17) {
      uVar11 = uVar17 + 1;
      dVar24 = adStack_200[uVar17 + 1];
      do {
        dVar23 = adStack_200[uVar11 - 1] + dVar24;
        adStack_200[uVar11] = (adStack_200[uVar11 - 1] - dVar23) + dVar24;
        adStack_200[uVar11 - 1] = dVar23;
        uVar11 = uVar11 - 1;
        dVar24 = dVar23;
      } while (1 < uVar11);
      if (uVar17 != 1) {
        uVar11 = uVar17 + 1;
        dVar22 = adStack_200[uVar17 + 1];
        do {
          dVar24 = adStack_200[uVar11 - 1] + dVar22;
          adStack_200[uVar11] = (adStack_200[uVar11 - 1] - dVar24) + dVar22;
          adStack_200[uVar11 - 1] = dVar24;
          uVar11 = uVar11 - 1;
          dVar22 = dVar24;
        } while (2 < uVar11);
        uVar17 = uVar17 + 1;
        dVar22 = 0.0;
        do {
          dVar22 = dVar22 + adStack_200[uVar17];
          uVar17 = uVar17 - 1;
        } while (2 < uVar17);
      }
    }
    if (iVar4 == 0) {
      *in_EDX = adStack_200[1];
      in_EDX[1] = adStack_200[2];
      in_EDX[2] = dVar22;
    }
    else {
      *in_EDX = -adStack_200[1];
      in_EDX[1] = -adStack_200[2];
      in_EDX[2] = -dVar22;
    }
  }
  return uVar16 & 7;
}

