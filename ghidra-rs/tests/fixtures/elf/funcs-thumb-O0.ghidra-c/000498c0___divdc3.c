
/* WARNING: Unknown calling convention */

compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi
__divdc3(f64 lhs_real,f64 lhs_imag,f64 rhs_real,f64 rhs_imag)

{
  compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi cVar1;
  f64 *pfVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar7;
  uint uVar6;
  int iVar8;
  f64 fVar9;
  f64 fVar10;
  double dVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  double dVar14;
  undefined8 uVar15;
  f64 fStack_50;
  f64 local_48;
  
                    /* Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 d@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f64 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f64) result@[???] */
  fVar10 = fmax((f64)ABS((double)rhs_real),(f64)ABS((double)rhs_imag));
  iVar3 = SUB84(fVar10,0);
  uVar5 = (uint)((ulonglong)fVar10 >> 0x20);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: i32 e@[???] */
  if (uVar5 >> 0x14 == 0x7ff) {
    iVar8 = 0x7fffffff;
    if (0x7fefffff < uVar5 && (uint)(iVar3 == 0) <= 0x7ff00000 - uVar5) {
      iVar8 = -0x80000000;
    }
    uVar4 = iVar8 + 0x80000001;
joined_r0x0004997c:
    iVar3 = 0;
    if (1 < uVar4) {
      rhs_real = ldexp__func_38(rhs_real,-iVar8);
      rhs_imag = ldexp__func_38(rhs_imag,-iVar8);
      iVar3 = iVar8;
    }
  }
  else {
    uVar4 = uVar5 >> 0x14;
    if (uVar4 != 0) {
      iVar8 = uVar4 - 0x3ff;
      uVar4 = uVar4 + 0x7ffffc02;
      goto joined_r0x0004997c;
    }
    if (iVar3 != 0 || uVar5 != 0) {
      iVar3 = LZCOUNT(iVar3) + 0x20;
      if (uVar5 != 0) {
        iVar3 = LZCOUNT(uVar5);
      }
      iVar8 = -iVar3 + -0x3f3;
      uVar4 = -iVar3 + 0x7ffffc0e;
      goto joined_r0x0004997c;
    }
    iVar3 = 0;
    iVar8 = -0x80000000;
  }
  dVar11 = (double)rhs_imag * (double)rhs_imag + (double)rhs_real * (double)rhs_real;
  fVar10 = ldexp__func_38((f64)(((double)lhs_imag * (double)rhs_imag +
                                (double)lhs_real * (double)rhs_real) / dVar11),-iVar3);
  fVar9 = ldexp__func_38((f64)(((double)lhs_imag * (double)rhs_real -
                               (double)lhs_real * (double)rhs_imag) / dVar11),-iVar3);
  pfVar2 = &local_48;
  if (!NAN((double)fVar10) || (!NAN((double)fVar10) || !NAN((double)fVar9))) goto LAB_00049a08;
                    /* Unresolved local var: f64 zero@[???]
                       Unresolved local var: f64 one@[???] */
  if ((dVar11 != 0.0) || (NAN((double)lhs_real) && (NAN((double)lhs_real) && NAN((double)lhs_imag)))
     ) {
                    /* Unresolved local var: u64 remove_sign@[???] */
    uVar5 = (uint)((ulonglong)lhs_imag >> 0x20) & 0x7fffffff ^ 0x7ff00000;
    uVar4 = (uint)((ulonglong)lhs_real >> 0x20) & 0x7fffffff ^ 0x7ff00000;
    uVar6 = (uint)((ulonglong)rhs_real >> 0x20);
    uVar7 = (uint)((ulonglong)rhs_imag >> 0x20);
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 remove_sign@[???] */
    if (((SUB84(lhs_real,0) == 0 && uVar4 == 0) || (SUB84(lhs_imag,0) == 0 && uVar5 == 0)) &&
       (((uVar6 & 0x7fffffff) < 0x7ff00000 && ((uVar7 & 0x7fffffff) < 0x7ff00000)))) {
                    /* Unresolved local var: f64 boxed_b@[???]
                       Unresolved local var: f64 boxed_a@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      uVar12 = 0;
      if (SUB84(lhs_imag,0) == 0 && uVar5 == 0) {
        uVar12 = 0x3ff0000000000000;
      }
      uVar15 = 0;
      uVar13 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
      if (SUB84(lhs_real,0) == 0 && uVar4 == 0) {
        uVar15 = 0x3ff0000000000000;
      }
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      dVar14 = (double)VectorBitwiseSelect(uVar13,lhs_imag,uVar12);
      dVar11 = (double)VectorBitwiseSelect(uVar13,lhs_real,uVar15);
      fVar9 = (f64)((dVar14 * (double)rhs_real - dVar11 * (double)rhs_imag) * DAT_00049b98);
      fVar10 = (f64)((dVar11 * (double)rhs_real - dVar14 * (double)rhs_imag) * DAT_00049b98);
    }
    else {
      if (iVar8 != 0x7fffffff) goto LAB_00049a08;
      uVar5 = (uint)((ulonglong)ABS((double)lhs_real) >> 0x20);
      if (uVar5 < 0x7ff00000) {
        uVar5 = (uint)((ulonglong)ABS((double)lhs_imag) >> 0x20);
      }
      if (0x7fefffff < uVar5) goto LAB_00049a08;
                    /* Unresolved local var: f64 boxed_c@[???]
                       Unresolved local var: f64 boxed_d@[???]
                       Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      uVar13 = 0;
      uVar15 = 0;
      uVar12 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
      if (SUB84(rhs_real,0) == 0 && (uVar6 & 0x7fffffff) == 0x7ff00000) {
        uVar13 = 0x3ff0000000000000;
      }
      if (SUB84(rhs_imag,0) == 0 && (uVar7 & 0x7fffffff) == 0x7ff00000) {
        uVar15 = 0x3ff0000000000000;
      }
      dVar14 = (double)VectorBitwiseSelect(uVar12,rhs_real,uVar13);
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      dVar11 = (double)VectorBitwiseSelect(uVar12,rhs_imag,uVar15);
      fVar9 = (f64)(((double)lhs_imag * dVar14 - (double)lhs_real * dVar11) * 0.0);
      fVar10 = (f64)(((double)lhs_imag * dVar11 + (double)lhs_real * dVar14) * 0.0);
    }
  }
  else {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
    uVar12 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
    dVar11 = (double)VectorBitwiseSelect(uVar12,rhs_real,DAT_00049b98);
    fVar9 = (f64)((double)lhs_imag * dVar11);
    fVar10 = (f64)((double)lhs_real * dVar11);
  }
  pfVar2 = &fStack_50;
LAB_00049a08:
  *pfVar2 = fVar9;
  cVar1.imag = fVar9;
  cVar1.real = fVar10;
  return cVar1;
}

