
/* WARNING: Unknown calling convention */

compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi
__muldc3(f64 lhs_real,f64 lhs_imag,f64 rhs_real,f64 rhs_imag)

{
  compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi cVar1;
  double *pdVar2;
  uint uVar3;
  bool bVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  double dVar10;
  f64 fVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  double local_18;
  double dStack_10;
  
  uVar3 = (uint)((ulonglong)lhs_imag >> 0x20);
                    /* Unresolved local var: f64 bd@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 b@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 d@[???]
                       Unresolved local var: f64 ac@[???]
                       Unresolved local var: compiler_rt.Complex(f64) z@[???]
                       Unresolved local var: f64 ad@[???]
                       Unresolved local var: f64 bc@[???]
                       Unresolved local var: f64 zero@[???]
                       Unresolved local var: f64 one@[???] */
  dVar7 = (double)lhs_imag * (double)rhs_imag;
  pdVar2 = &dStack_10;
  dVar8 = (double)lhs_real * (double)rhs_real;
  dVar6 = dVar8 - dVar7;
  dVar9 = (double)lhs_real * (double)rhs_imag;
  dVar10 = (double)lhs_imag * (double)rhs_real;
  dVar5 = dVar10 + dVar9;
  if (!NAN(dVar6) || (!NAN(dVar6) || !NAN(dVar5))) goto LAB_0004ba54;
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u64 remove_sign@[???] */
  uVar12 = 0x3ff0000000000000;
  if (SUB84(lhs_real,0) == 0 && ((uint)((ulonglong)lhs_real >> 0x20) & 0x7fffffff) == 0x7ff00000) {
LAB_0004b964:
                    /* Unresolved local var: u64 remove_sign@[???] */
    bVar4 = true;
    uVar14 = 0;
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
    uVar13 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
    if (SUB84(lhs_imag,0) == 0 && (uVar3 & 0x7fffffff) == 0x7ff00000) {
      uVar14 = 0x3ff0000000000000;
    }
    fVar11 = (f64)VectorBitwiseSelect(uVar13,rhs_real,0);
    lhs_real = (f64)VectorBitwiseInsertIfFalse(lhs_real,uVar12,uVar13);
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
    lhs_imag = (f64)VectorBitwiseInsertIfFalse(lhs_imag,uVar14,uVar13);
    if (NAN((double)rhs_real)) {
      rhs_real = fVar11;
    }
    if (NAN((double)rhs_imag)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      rhs_imag = (f64)VectorBitwiseInsertIfFalse(rhs_imag,0,uVar13);
    }
  }
  else {
                    /* Unresolved local var: u64 remove_sign@[???] */
    bVar4 = false;
    uVar12 = 0;
    if (SUB84(lhs_imag,0) == 0 && (uVar3 & 0x7fffffff) == 0x7ff00000) goto LAB_0004b964;
  }
                    /* Unresolved local var: u64 remove_sign@[???] */
  uVar12 = 0x3ff0000000000000;
  uVar3 = (uint)((ulonglong)rhs_imag >> 0x20);
                    /* Unresolved local var: u64 remove_sign@[???] */
  if ((SUB84(rhs_real,0) == 0 && ((uint)((ulonglong)rhs_real >> 0x20) & 0x7fffffff) == 0x7ff00000)
     || (uVar12 = 0, SUB84(rhs_imag,0) == 0 && (uVar3 & 0x7fffffff) == 0x7ff00000)) {
                    /* Unresolved local var: u64 remove_sign@[???] */
    uVar14 = 0;
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
    uVar13 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
    rhs_real = (f64)VectorBitwiseInsertIfFalse(rhs_real,uVar12,uVar13);
    dVar5 = (double)VectorBitwiseSelect(uVar13,lhs_real,0);
    if (SUB84(rhs_imag,0) == 0 && (uVar3 & 0x7fffffff) == 0x7ff00000) {
      uVar14 = 0x3ff0000000000000;
    }
    rhs_imag = (f64)VectorBitwiseInsertIfFalse(rhs_imag,uVar14,uVar13);
    if (NAN((double)lhs_real)) {
      lhs_real = (f64)dVar5;
    }
    if (NAN((double)lhs_imag)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      lhs_imag = (f64)VectorBitwiseInsertIfFalse(lhs_imag,0,uVar13);
    }
  }
  else if (!bVar4) {
    if (SUB84(dVar10,0) != 0 || ((uint)((ulonglong)dVar10 >> 0x20) & 0x7fffffff) != 0x7ff00000) {
      bVar4 = SUB84(dVar9,0) != 0 || ((uint)((ulonglong)dVar9 >> 0x20) & 0x7fffffff) != 0x7ff00000;
      uVar3 = 0;
      if (bVar4) {
        uVar3 = LZCOUNT(SUB84(dVar8,0) | (uint)((ulonglong)dVar8 >> 0x20) & 0x7fffffff ^ 0x7ff00000)
        ;
      }
      if ((bVar4 && uVar3 >> 5 == 0) &&
         (SUB84(dVar7,0) != 0 || ((uint)((ulonglong)dVar7 >> 0x20) & 0x7fffffff) != 0x7ff00000))
      goto LAB_0004ba54;
    }
    uVar12 = VectorShiftLeft(0x8000000080000000,0x20,0x40,0);
    dVar5 = (double)VectorBitwiseSelect(uVar12,rhs_real,0);
    if (NAN((double)rhs_real)) {
      rhs_real = (f64)dVar5;
    }
    dVar5 = (double)VectorBitwiseSelect(uVar12,lhs_imag,0);
    if (NAN((double)lhs_imag)) {
      lhs_imag = (f64)dVar5;
    }
    dVar5 = (double)VectorBitwiseSelect(uVar12,lhs_real,0);
    if (NAN((double)lhs_real)) {
      lhs_real = (f64)dVar5;
    }
    if (NAN((double)rhs_imag)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      rhs_imag = (f64)VectorBitwiseInsertIfFalse(rhs_imag,0,uVar12);
    }
  }
  dVar5 = ((double)lhs_real * (double)rhs_imag + (double)lhs_imag * (double)rhs_real) * DAT_0004bb48
  ;
  dVar6 = ((double)lhs_real * (double)rhs_real - (double)lhs_imag * (double)rhs_imag) * DAT_0004bb48
  ;
  pdVar2 = &local_18;
LAB_0004ba54:
  *pdVar2 = dVar5;
  cVar1.imag._0_4_ = SUB84(dVar5,0);
  cVar1.real = (f64)dVar6;
  cVar1.imag._4_4_ = (int)((ulonglong)dVar5 >> 0x20);
  return cVar1;
}

