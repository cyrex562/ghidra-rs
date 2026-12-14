
void __divdc3(f64 lhs_real,f64 lhs_imag,f64 rhs_real,f64 rhs_imag)

{
  bool bVar1;
  double dVar2;
  f64 *pfVar3;
  double *in_a0;
  uint uVar4;
  i32 in_a2;
  i32 n;
  undefined4 in_a3;
  int iVar5;
  f64 fVar6;
  uint uVar8;
  f64 fVar7;
  undefined4 uVar9;
  uint uVar10;
  double dVar11;
  uint uVar12;
  double dVar13;
  f64 in_stack_00000020;
  f64 fStack_60;
  f64 local_58;
  
                    /* Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 d@[???]
                       Unresolved local var: f64 b@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f64 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f64) result@[???] */
  uVar9 = SUB84(rhs_imag,0);
  uVar10 = (uint)((ulonglong)rhs_imag >> 0x20) & 0x7fffffff;
  n = in_a2;
  fVar6 = fmax((f64)ABS((double)rhs_imag),(f64)ABS((double)in_stack_00000020));
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: i32 e@[???] */
  uVar8 = (uint)((ulonglong)fVar6 >> 0x20);
  iVar5 = SUB84(fVar6,0);
  dVar11 = (double)CONCAT44(in_a3,in_a2);
  uVar4 = uVar8 >> 0x14;
  if (uVar4 == 0x7ff) {
    bVar1 = 0x7ff00000 < uVar8;
    if (uVar8 == 0x7ff00000) {
      bVar1 = iVar5 != 0;
    }
    iVar5 = 0x7fffffff;
    if (bVar1) {
      iVar5 = -0x80000000;
    }
  }
  else if (uVar4 == 0) {
    if (iVar5 == 0 && uVar8 == 0) {
      iVar5 = -0x80000000;
      goto LAB_0005f738;
    }
    iVar5 = LZCOUNT(iVar5) + 0x20;
    if (uVar8 != 0) {
      iVar5 = LZCOUNT(uVar8);
    }
    iVar5 = -0x3f3 - iVar5;
  }
  else {
    iVar5 = uVar4 - 0x3ff;
  }
  if (1 < iVar5 + 0x80000001U) {
    rhs_imag = ldexp__func_29((f64)CONCAT44(uVar10,uVar9),n);
    in_stack_00000020 = ldexp__func_29((f64)CONCAT44(uVar10,uVar9),n);
  }
LAB_0005f738:
  dVar13 = (double)rhs_imag * (double)rhs_imag +
           (double)in_stack_00000020 * (double)in_stack_00000020;
  fVar6 = ldexp__func_29((f64)CONCAT44(uVar10,uVar9),n);
  fVar7 = ldexp__func_29((f64)CONCAT44(uVar10,uVar9),n);
  pfVar3 = &local_58;
  if ((NAN((double)fVar6)) && (NAN((double)fVar7))) {
                    /* Unresolved local var: f64 zero@[???]
                       Unresolved local var: f64 one@[???] */
    uVar10 = (uint)((ulonglong)rhs_imag >> 0x20);
    if ((dVar13 != 0.0) || ((NAN(dVar11) && (NAN((double)rhs_real))))) {
                    /* Unresolved local var: u64 remove_sign@[???] */
      uVar12 = (uint)((ulonglong)dVar11 >> 0x20);
      uVar8 = (uint)((ulonglong)rhs_real >> 0x20);
      uVar4 = (uint)((ulonglong)in_stack_00000020 >> 0x20);
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 remove_sign@[???] */
      if ((((SUB84(dVar11,0) == 0 && (uVar12 & 0x7fffffff) == 0x7ff00000) ||
           (SUB84(rhs_real,0) == 0 && (uVar8 & 0x7fffffff) == 0x7ff00000)) &&
          ((uVar10 & 0x7ff00000) >> 0x14 < 0x7ff)) && ((uVar4 & 0x7ff00000) >> 0x14 < 0x7ff)) {
                    /* Unresolved local var: f64 boxed_b@[???]
                       Unresolved local var: f64 boxed_a@[???]
                       Unresolved local var: u64 sign_bit_mask@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
        pfVar3 = &fStack_60;
        uVar10 = 0;
        if (SUB84(dVar11,0) == 0 && (uVar12 & 0x7fffffff) == 0x7ff00000) {
          uVar10 = 0x3ff00000;
        }
        uVar4 = 0;
        if (SUB84(rhs_real,0) == 0 && (uVar8 & 0x7fffffff) == 0x7ff00000) {
          uVar4 = 0x3ff00000;
        }
        dVar11 = (double)((ulonglong)(uVar4 | uVar8 & 0x80000000) << 0x20);
        dVar13 = (double)((ulonglong)(uVar10 | uVar12 & 0x80000000) << 0x20);
        fVar7 = (f64)((dVar11 * (double)rhs_imag - dVar13 * (double)in_stack_00000020) * INFINITY);
        fVar6 = (f64)((dVar13 * (double)rhs_imag - dVar11 * (double)in_stack_00000020) * INFINITY);
      }
      else if (((iVar5 == 0x7fffffff) && ((uVar12 & 0x7fffffff) >> 0x14 < 0x7ff)) &&
              ((uVar8 & 0x7fffffff) >> 0x14 < 0x7ff)) {
                    /* Unresolved local var: f64 boxed_c@[???]
                       Unresolved local var: f64 boxed_d@[???]
                       Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
        uVar8 = 0;
                    /* Unresolved local var: u64 remove_sign@[???] */
        if (SUB84(rhs_imag,0) == 0 && (uVar10 & 0x7fffffff) == 0x7ff00000) {
          uVar8 = 0x3ff00000;
        }
        pfVar3 = &fStack_60;
        dVar13 = (double)((ulonglong)(uVar8 | uVar10 & 0x80000000) << 0x20);
        uVar10 = 0;
        if (SUB84(in_stack_00000020,0) == 0 && (uVar4 & 0x7fffffff) == 0x7ff00000) {
          uVar10 = 0x3ff00000;
        }
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
        dVar2 = (double)((ulonglong)(uVar10 | uVar4 & 0x80000000) << 0x20);
        fVar7 = (f64)(((double)rhs_real * dVar13 - dVar11 * dVar2) * 0.0);
        fVar6 = (f64)((dVar11 * dVar13 + (double)rhs_real * dVar2) * 0.0);
      }
    }
    else {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      pfVar3 = &fStack_60;
      dVar13 = (double)((ulonglong)(uVar10 & 0x80000000 | 0x7ff00000) << 0x20);
      fVar7 = (f64)((double)rhs_real * dVar13);
      fVar6 = (f64)(dVar11 * dVar13);
    }
  }
  *pfVar3 = fVar7;
  in_a0[1] = (double)fVar7;
  *in_a0 = (double)fVar6;
  return;
}

