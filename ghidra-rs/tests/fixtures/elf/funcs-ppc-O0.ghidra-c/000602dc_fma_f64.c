
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Unknown calling convention */

f64 fma_f64(f64 x,f64 y,f64 z)

{
  bool bVar1;
  longlong lVar2;
  ulonglong uVar3;
  int iVar4;
  double *pdVar5;
  ulonglong in_r4;
  int iVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  double dVar10;
  double dVar11;
  f64 fVar12;
  f64 in_stack_ffffff68;
  uint uStack_5c;
  uint uStack_4c;
  uint uStack_3c;
  uint local_38;
  uint local_30;
  uint local_28;
  
                    /* Unresolved local var: math.frexp.Frexp(f64) x1@[???]
                       Unresolved local var: f64 xs@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: math.frexp.Frexp(f64) x2@[???]
                       Unresolved local var: f64 ys@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: i32 spread@[???]
                       Unresolved local var: math.frexp.Frexp(f64) x3@[???]
                       Unresolved local var: f64 zs@[???]
                       Unresolved local var: compiler_rt.fma.dd r@[???]
                       Unresolved local var: compiler_rt.fma.dd xy@[???]
                       Unresolved local var: f64 adj@[???] */
  local_28 = (uint)((ulonglong)x >> 0x20);
                    /* Unresolved local var: u64 remove_sign@[???] */
  uVar3 = (ulonglong)(local_28 >> 0x14) & 0x7ff;
  if (0x7fe < uVar3) goto LAB_000603a0;
                    /* Unresolved local var: u64 remove_sign@[???] */
  local_30 = (uint)((ulonglong)y >> 0x20);
  uVar3 = (ulonglong)local_30 & 0x7fffffff;
  if (0x7fefffff < uVar3) goto LAB_000603a0;
                    /* Unresolved local var: u64 remove_sign@[???] */
  local_38 = (uint)((ulonglong)z >> 0x20);
  in_r4 = (ulonglong)(0x7fefffff < (local_38 & 0x7fffffff));
  if ((local_38 & 0x7fffffff) == 0x7ff00000) {
    uVar3 = 1;
    goto LAB_000603a0;
  }
  uVar3 = in_r4;
  if ((((in_r4 != 0) || (uVar3 = 0x10000, (double)x == 0.0)) || ((double)y == 0.0)) ||
     ((double)z == 0.0)) goto LAB_000603a0;
  uStack_3c = SUB84(x,0);
                    /* Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???] */
  uVar8 = local_28 >> 0x14 & 0x7ff;
  if (uVar8 == 0x7ff) {
LAB_00060410:
    iVar4 = 0;
  }
  else if (uVar8 == 0) {
    if (((ulonglong)x & 0xffffffff) == 0 && ((ulonglong)x & 0xfffff00000000) == 0)
    goto LAB_00060410;
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
    uVar8 = local_28 << 0xc | uStack_3c >> 0x14;
    if (uVar8 == 0) {
      uVar3 = LZCOUNT(uStack_3c << 0xc) + 0x20;
    }
    else {
      uVar3 = LZCOUNT(uVar8);
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
    uVar9 = (int)uVar3 + 1U & 0x3f;
    bVar1 = (uVar3 & 0x3f) < 0x33;
    uVar8 = 0;
    if (bVar1) {
      iVar4 = uStack_3c << uVar9;
    }
    else {
      iVar4 = 0;
    }
    if (bVar1) {
      uVar8 = (local_28 << uVar9 | uStack_3c >> (0x20 - uVar9 & 0x3f) |
              uStack_3c << (uVar9 - 0x20 & 0x3f)) & 0xfffff;
    }
    x = (f64)(CONCAT44(uVar8 | local_28 & 0x80000000,iVar4) | 0x3fe0000000000000);
    iVar4 = -0x3fe - (int)uVar3;
  }
  else {
    x = (f64)((ulonglong)x & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar4 = (local_28 >> 0x14 & 0x7ff) - 0x3fe;
  }
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: u11 e@[???]
                       Unresolved local var: math.frexp.Frexp(f64) result@[???] */
  uVar8 = local_30 >> 0x14 & 0x7ff;
  uStack_4c = SUB84(y,0);
  if (uVar8 == 0x7ff) {
LAB_000604f0:
    iVar6 = 0;
  }
  else if (uVar8 == 0) {
    if (((ulonglong)y & 0xffffffff) == 0 && ((ulonglong)y & 0xfffff00000000) == 0)
    goto LAB_000604f0;
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
    uVar8 = local_30 << 0xc | uStack_4c >> 0x14;
    if (uVar8 == 0) {
      uVar3 = LZCOUNT(uStack_4c << 0xc) + 0x20;
    }
    else {
      uVar3 = LZCOUNT(uVar8);
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
    uVar9 = (int)uVar3 + 1U & 0x3f;
    bVar1 = (uVar3 & 0x3f) < 0x33;
    uVar8 = 0;
    if (bVar1) {
      iVar6 = uStack_4c << uVar9;
    }
    else {
      iVar6 = 0;
    }
    if (bVar1) {
      uVar8 = (local_30 << uVar9 | uStack_4c >> (0x20 - uVar9 & 0x3f) |
              uStack_4c << (uVar9 - 0x20 & 0x3f)) & 0xfffff;
    }
    y = (f64)(CONCAT44(uVar8 | local_30 & 0x80000000,iVar6) | 0x3fe0000000000000);
    iVar6 = -0x3fe - (int)uVar3;
  }
  else {
    y = (f64)((ulonglong)y & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar6 = (local_30 >> 0x14 & 0x7ff) - 0x3fe;
  }
                    /* Unresolved local var: u64 v@[???]
                       Unresolved local var: u52 m@[???]
                       Unresolved local var: math.frexp.Frexp(f64) result@[???]
                       Unresolved local var: u11 e@[???] */
  uVar8 = local_38 >> 0x14 & 0x7ff;
  uStack_5c = SUB84(z,0);
  if (uVar8 == 0x7ff) {
LAB_000605d0:
    iVar7 = 0;
  }
  else if (uVar8 == 0) {
    if (((ulonglong)z & 0xffffffff) == 0 && ((ulonglong)z & 0xfffff00000000) == 0)
    goto LAB_000605d0;
                    /* Unresolved local var: u6 offset@[???]
                       Unresolved local var: u6 shift@[???] */
    uVar8 = local_38 << 0xc | uStack_5c >> 0x14;
    if (uVar8 == 0) {
      uVar3 = LZCOUNT(uStack_5c << 0xc) + 0x20;
    }
    else {
      uVar3 = LZCOUNT(uVar8);
    }
                    /* Unresolved local var: bool is_shl@[???]
                       Unresolved local var: u6 abs_shift_amt@[???] */
    uVar9 = (int)uVar3 + 1U & 0x3f;
    bVar1 = (uVar3 & 0x3f) < 0x33;
    uVar8 = 0;
    if (bVar1) {
      iVar7 = uStack_5c << uVar9;
    }
    else {
      iVar7 = 0;
    }
    if (bVar1) {
      uVar8 = (local_38 << uVar9 | uStack_5c >> (0x20 - uVar9 & 0x3f) |
              uStack_5c << (uVar9 - 0x20 & 0x3f)) & 0xfffff;
    }
    z = (f64)(CONCAT44(uVar8 | local_38 & 0x80000000,iVar7) | 0x3fe0000000000000);
    iVar7 = -0x3fe - (int)uVar3;
  }
  else {
    z = (f64)((ulonglong)z & 0x800fffffffffffff | 0x3fe0000000000000);
    iVar7 = (local_38 >> 0x14 & 0x7ff) - 0x3fe;
  }
  iVar6 = iVar6 + iVar4;
  if (iVar6 - iVar7 < 0x6b) {
    ldexp__func_29(in_stack_ffffff68,-(iVar6 - iVar7));
  }
  else {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
    if (((ulonglong)z & 0x8000000000000000) == 0) {
      pdVar5 = (double *)&DAT_00010ea8;
    }
    else {
      pdVar5 = (double *)&DAT_00011280;
    }
    z = (f64)*pdVar5;
  }
                    /* Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 split@[???]
                       Unresolved local var: f64 p@[???]
                       Unresolved local var: f64 hb@[???]
                       Unresolved local var: f64 ha@[???]
                       Unresolved local var: f64 lb@[???]
                       Unresolved local var: f64 la@[???]
                       Unresolved local var: f64 q@[???] */
  dVar10 = (double)y * 134217729.0 + ((double)y - (double)y * 134217729.0);
  dVar11 = (double)x * 134217729.0 + ((double)x - (double)x * 134217729.0);
                    /* Unresolved local var: f64 s@[???]
                       Unresolved local var: compiler_rt.fma.dd ret@[???] */
  dVar10 = dVar11 * dVar10 + ((double)x - dVar11) * dVar10 + dVar11 * ((double)y - dVar10) +
           (double)z;
  if (dVar10 == 0.0) {
    fVar12 = ldexp__func_29(in_stack_ffffff68,iVar6);
    in_r4 = (ulonglong)fVar12 & 0xffffffff;
    uVar3 = (ulonglong)fVar12 >> 0x20;
    goto LAB_000603a0;
  }
                    /* Unresolved local var: compiler_rt.fma.dd sum@[???]
                       Unresolved local var: compiler_rt.fma.dd ret@[???]
                       Unresolved local var: f64 s@[???] */
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: i32 e@[???] */
  uVar8 = (uint)((ulonglong)dVar10 >> 0x20);
  uVar3 = (ulonglong)dVar10 & 0xffffffff;
  uVar9 = uVar8 >> 0x14 & 0x7ff;
  uVar8 = uVar8 & 0x7fffffff;
  if (uVar9 == 0x7ff) {
    bVar1 = true;
    if (uVar8 < 0x7ff00001) {
      bVar1 = false;
      lVar2 = (1 - uVar3) - (ulonglong)(uVar3 == 0);
      if (uVar8 != 0x7ff00000) goto LAB_00060830;
LAB_00060800:
      if ((uVar3 + lVar2 & 0xffffffff) != 0) goto LAB_00060840;
    }
    else {
      lVar2 = -(ulonglong)(uVar3 == 0) - (uVar3 - 1);
      if (uVar8 == 0x7ff00000) goto LAB_00060800;
LAB_00060830:
      if (bVar1) {
LAB_00060840:
        iVar4 = iVar6 + -0x80000000;
        goto joined_r0x000607dc;
      }
    }
    iVar4 = iVar6 + 0x7fffffff;
  }
  else if (uVar9 == 0) {
    if (uVar3 == 0 && ((ulonglong)dVar10 & 0x7fffffff00000000) == 0) {
      iVar4 = iVar6 + -0x80000000;
    }
    else if (((ulonglong)dVar10 & 0x7fffffff00000000) == 0) {
      iVar4 = (-0x3f3 - ((int)LZCOUNT(SUB84(dVar10,0)) + 0x20)) + iVar6;
    }
    else {
      iVar4 = (-0x3f3 - (int)LZCOUNT(uVar8)) + iVar6;
    }
  }
  else {
    iVar4 = (uVar9 - 0x3ff) + iVar6;
  }
joined_r0x000607dc:
  if (iVar4 < -0x3fe) {
    fVar12 = add_and_denorm(in_stack_ffffff68,(f64)dVar10,iVar6);
    in_r4 = (ulonglong)fVar12 & 0xffffffff;
    uVar3 = (ulonglong)fVar12 >> 0x20;
  }
  else {
    fVar12 = ldexp__func_29(in_stack_ffffff68,iVar6);
    in_r4 = (ulonglong)fVar12 & 0xffffffff;
    uVar3 = (ulonglong)fVar12 >> 0x20;
  }
LAB_000603a0:
  return (f64)CONCAT44((int)uVar3,(int)in_r4);
}

