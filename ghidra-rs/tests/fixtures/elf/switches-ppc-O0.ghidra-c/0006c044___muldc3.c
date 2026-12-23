
/* WARNING: Type propagation algorithm not settling */
/* WARNING: Unknown calling convention */

compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *
__muldc3(f64 lhs_real,f64 lhs_imag,f64 rhs_real,f64 rhs_imag)

{
  bool bVar1;
  compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *pcVar2;
  float *pfVar3;
  f64 fVar4;
  double dVar5;
  double dVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  uint local_80;
  uint local_78;
  int iStack_74;
  uint local_70;
  int iStack_6c;
  uint local_68;
  int iStack_64;
  uint local_60;
  uint uStack_5c;
  uint local_58;
  uint local_28;
  uint uStack_24;
  uint local_20;
  undefined1 local_18 [24];
  
                    /* Unresolved local var: f64 ac@[???]
                       Unresolved local var: f64 a@[???]
                       Unresolved local var: f64 b@[???]
                       Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 d@[???]
                       Unresolved local var: f64 bd@[???]
                       Unresolved local var: f64 ad@[???]
                       Unresolved local var: f64 bc@[???]
                       Unresolved local var: f64 zero@[???]
                       Unresolved local var: f64 one@[???]
                       Unresolved local var: compiler_rt.Complex(f64) z@[???] */
  dVar8 = (double)lhs_real * (double)rhs_real;
  pcVar2 = (compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *)(local_18 + 8);
  dVar7 = (double)lhs_imag * (double)rhs_imag;
  dVar6 = (double)lhs_real * (double)rhs_imag;
  dVar5 = (double)lhs_imag * (double)rhs_real;
  fVar4 = (f64)(dVar5 + dVar6);
  if ((!NAN(dVar8 - dVar7)) || (!NAN((double)fVar4))) goto LAB_0006c2c8;
                    /* Unresolved local var: bool recalc@[???]
                       Unresolved local var: u64 remove_sign@[???] */
  local_20 = (uint)((ulonglong)lhs_real >> 0x20);
  uStack_24 = SUB84(lhs_imag,0);
  local_28 = (uint)((ulonglong)lhs_imag >> 0x20);
  if (((ulonglong)lhs_real & 0xffffffff) == 0 && (local_20 & 0x7fffffff) == 0x7ff00000) {
    dVar9 = 1.0;
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
joined_r0x0006c0ec:
    if (((ulonglong)lhs_real & 0x8000000000000000) == 0) {
      lhs_real = (f64)ABS(dVar9);
    }
    else {
      lhs_real = (f64)((ulonglong)dVar9 | 0x8000000000000000);
    }
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
    if (((ulonglong)lhs_imag & 0x8000000000000000) == 0) {
      lhs_imag = (f64)ABS(*(double *)
                           (&DAT_00010408 +
                           ((uint)((ulonglong)
                                   LZCOUNT(uStack_24 | local_28 & 0x7fffffff ^ 0x7ff00000) >> 2) & 8
                           )));
      if (((ulonglong)rhs_real & 0x8000000000000000) == 0) goto LAB_0006c16c;
LAB_0006c144:
      pfVar3 = (float *)&DAT_00010264;
    }
    else {
      lhs_imag = (f64)((ulonglong)
                       *(double *)
                        (&DAT_00010408 +
                        ((uint)((ulonglong)LZCOUNT(uStack_24 | local_28 & 0x7fffffff ^ 0x7ff00000)
                               >> 2) & 8)) | 0x8000000000000000);
      if (((ulonglong)rhs_real & 0x8000000000000000) != 0) goto LAB_0006c144;
LAB_0006c16c:
      pfVar3 = (float *)&DAT_0001024c;
    }
    if (NAN((double)rhs_real)) {
      rhs_real = (f64)(double)*pfVar3;
    }
    bVar1 = true;
    if (NAN((double)rhs_imag)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      if (((ulonglong)rhs_imag & 0x8000000000000000) == 0) {
        pfVar3 = (float *)&DAT_0001024c;
      }
      else {
        pfVar3 = (float *)&DAT_00010264;
      }
      rhs_imag = (f64)(double)*pfVar3;
    }
  }
  else {
                    /* Unresolved local var: u64 remove_sign@[???] */
    bVar1 = false;
    if (((ulonglong)lhs_imag & 0xffffffff) == 0 && (local_28 & 0x7fffffff) == 0x7ff00000) {
      dVar9 = 0.0;
      goto joined_r0x0006c0ec;
    }
  }
                    /* Unresolved local var: u64 remove_sign@[???] */
  local_58 = (uint)((ulonglong)rhs_real >> 0x20);
  uStack_5c = SUB84(rhs_imag,0);
  local_60 = (uint)((ulonglong)rhs_imag >> 0x20);
  if (((ulonglong)rhs_real & 0xffffffff) == 0 && (local_58 & 0x7fffffff) == 0x7ff00000) {
    dVar5 = 1.0;
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
joined_r0x0006c1f8:
    if (((ulonglong)rhs_real & 0x8000000000000000) == 0) {
      rhs_real = (f64)ABS(dVar5);
    }
    else {
      rhs_real = (f64)((ulonglong)dVar5 | 0x8000000000000000);
    }
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
    if (((ulonglong)rhs_imag & 0x8000000000000000) == 0) {
      rhs_imag = (f64)ABS(*(double *)
                           (&DAT_00010408 +
                           ((uint)((ulonglong)
                                   LZCOUNT(uStack_5c | local_60 & 0x7fffffff ^ 0x7ff00000) >> 2) & 8
                           )));
      if (((ulonglong)lhs_real & 0x8000000000000000) == 0) goto LAB_0006c27c;
LAB_0006c250:
      pfVar3 = (float *)&DAT_00010264;
      if (NAN((double)lhs_real)) {
LAB_0006c260:
        lhs_real = (f64)(double)*pfVar3;
      }
    }
    else {
      rhs_imag = (f64)((ulonglong)
                       *(double *)
                        (&DAT_00010408 +
                        ((uint)((ulonglong)LZCOUNT(uStack_5c | local_60 & 0x7fffffff ^ 0x7ff00000)
                               >> 2) & 8)) | 0x8000000000000000);
      if (((ulonglong)lhs_real & 0x8000000000000000) != 0) goto LAB_0006c250;
LAB_0006c27c:
      pfVar3 = (float *)&DAT_0001024c;
      if (NAN((double)lhs_real)) goto LAB_0006c260;
    }
    dVar6 = (double)lhs_real;
    if (NAN((double)lhs_imag)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      if (((ulonglong)lhs_imag & 0x8000000000000000) == 0) {
        lhs_imag = 0.0;
      }
      else {
        lhs_imag = -0.0;
      }
    }
  }
  else {
                    /* Unresolved local var: u64 remove_sign@[???] */
    if (((ulonglong)rhs_imag & 0xffffffff) == 0 && (local_60 & 0x7fffffff) == 0x7ff00000) {
      dVar5 = 0.0;
      goto joined_r0x0006c1f8;
    }
    if (bVar1) {
      dVar6 = (double)lhs_real;
    }
    else {
      local_80 = (uint)((ulonglong)dVar5 >> 0x20);
                    /* Unresolved local var: u64 remove_sign@[???] */
      local_68 = (uint)((ulonglong)dVar8 >> 0x20);
      iStack_64 = SUB84(dVar8,0);
      local_70 = (uint)((ulonglong)dVar7 >> 0x20);
      iStack_6c = SUB84(dVar7,0);
      local_78 = (uint)((ulonglong)dVar6 >> 0x20);
      iStack_74 = SUB84(dVar6,0);
      if ((((((ulonglong)dVar5 & 0xffffffff) != 0 || (local_80 & 0x7fffffff) != 0x7ff00000) &&
           (iStack_74 != 0 || (local_78 & 0x7fffffff) != 0x7ff00000)) &&
          (iStack_64 != 0 || (local_68 & 0x7fffffff) != 0x7ff00000)) &&
         (iStack_6c != 0 || (local_70 & 0x7fffffff) != 0x7ff00000)) goto LAB_0006c2c8;
      dVar7 = -0.0;
      dVar5 = 0.0;
      dVar6 = dVar7;
      if (((ulonglong)lhs_real & 0x8000000000000000) == 0) {
        dVar6 = dVar5;
      }
      if (!NAN((double)lhs_real)) {
        dVar6 = (double)lhs_real;
      }
      dVar8 = dVar5;
      if (((ulonglong)lhs_imag & 0x8000000000000000) != 0) {
        dVar8 = dVar7;
      }
      if (!NAN((double)lhs_imag)) {
        dVar8 = (double)lhs_imag;
      }
      lhs_imag = (f64)dVar8;
      if (((ulonglong)rhs_real & 0x8000000000000000) != 0) {
        dVar5 = dVar7;
      }
      if (!NAN((double)rhs_real)) {
        dVar5 = (double)rhs_real;
      }
      rhs_real = (f64)dVar5;
      if (NAN((double)rhs_imag)) {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
        if (((ulonglong)rhs_imag & 0x8000000000000000) == 0) {
          pfVar3 = (float *)&DAT_0001024c;
        }
        else {
          pfVar3 = (float *)&DAT_00010264;
        }
        rhs_imag = (f64)(double)*pfVar3;
      }
    }
  }
  pcVar2 = (compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *)local_18;
  fVar4 = (f64)(((double)lhs_imag * (double)rhs_real + dVar6 * (double)rhs_imag) * INFINITY);
LAB_0006c2c8:
  pcVar2->real = fVar4;
  return pcVar2;
}

