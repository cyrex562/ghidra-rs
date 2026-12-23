
/* WARNING: Unknown calling convention */

compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *
__divdc3(f64 lhs_real,f64 lhs_imag,f64 rhs_real,f64 rhs_imag)

{
  bool bVar1;
  longlong lVar2;
  int iVar3;
  float *pfVar4;
  compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *pcVar5;
  ulonglong uVar6;
  double dVar7;
  double dVar8;
  double dVar9;
  f64 in_stack_ffffff28;
  uint local_90;
  uint local_88;
  uint local_80;
  uint local_78;
  uint local_70;
  int iStack_6c;
  uint local_68;
  uint local_58;
  int iStack_54;
  undefined1 auStack_50 [80];
  
                    /* Unresolved local var: f64 c@[???]
                       Unresolved local var: f64 d@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: f64 denom@[???]
                       Unresolved local var: compiler_rt.Complex(f64) result@[???] */
  dVar7 = ABS((double)rhs_real);
  fmax((f64)dVar7,(f64)ABS((double)rhs_imag));
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u64 signBit@[???]
                       Unresolved local var: u64 absMask@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: i32 e@[???] */
  local_58 = (uint)((ulonglong)dVar7 >> 0x20);
  iStack_54 = SUB84(dVar7,0);
  uVar6 = (ulonglong)(local_58 >> 0x14);
  if (uVar6 == 0x7ff) {
    bVar1 = iStack_54 != 0;
    if (local_58 != 0x7ff00000) {
      bVar1 = 0x7ff00000 < local_58;
    }
    uVar6 = 0xffffffff80000000;
    if (!bVar1) {
      uVar6 = 0x7fffffff;
    }
LAB_000695c0:
    iVar3 = 0;
    if (1 < (uVar6 + 0x80000001 & 0xffffffff)) {
      iVar3 = -(int)uVar6;
      ldexp__func_29(in_stack_ffffff28,iVar3);
      ldexp__func_29(in_stack_ffffff28,iVar3);
      iVar3 = (int)uVar6;
    }
  }
  else {
    if (uVar6 != 0) {
      uVar6 = uVar6 - 0x3ff;
      goto LAB_000695c0;
    }
    if (iStack_54 != 0 || local_58 != 0) {
      if (local_58 == 0) {
        lVar2 = LZCOUNT(iStack_54) + 0x20;
      }
      else {
        lVar2 = LZCOUNT(local_58);
      }
      uVar6 = -lVar2 - 0x3f3;
      goto LAB_000695c0;
    }
    iVar3 = 0;
    uVar6 = 0xffffffff80000000;
  }
  dVar9 = (double)rhs_real * (double)rhs_real + (double)rhs_imag * (double)rhs_imag;
  dVar7 = ((double)lhs_real * (double)rhs_real + (double)lhs_imag * (double)rhs_imag) / dVar9;
  ldexp__func_29(in_stack_ffffff28,-iVar3);
  dVar8 = ((double)lhs_imag * (double)rhs_real - (double)lhs_real * (double)rhs_imag) / dVar9;
  ldexp__func_29(in_stack_ffffff28,-iVar3);
  pcVar5 = (compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *)(auStack_50 + 8);
  if ((!NAN(dVar7)) || (!NAN(dVar8))) goto LAB_0006995c;
                    /* Unresolved local var: f64 zero@[???]
                       Unresolved local var: f64 one@[???] */
  if ((dVar9 != 0.0) || ((NAN((double)lhs_real) && (NAN((double)lhs_imag))))) {
                    /* Unresolved local var: u64 remove_sign@[???] */
    local_68 = (uint)((ulonglong)lhs_real >> 0x20);
    iStack_6c = SUB84(lhs_imag,0);
    local_70 = (uint)((ulonglong)lhs_imag >> 0x20);
    local_78 = (uint)((ulonglong)rhs_real >> 0x20);
    local_80 = (uint)((ulonglong)rhs_imag >> 0x20);
                    /* Unresolved local var: u64 remove_sign@[???] */
                    /* Unresolved local var: u64 remove_sign@[???] */
    if (((((ulonglong)lhs_real & 0xffffffff) == 0 && (local_68 & 0x7fffffff) == 0x7ff00000) ||
        (iStack_6c == 0 && (local_70 & 0x7fffffff) == 0x7ff00000)) &&
       (((((local_78 & 0x7fffffff) != 0x7ff00000 && ((local_78 & 0x7fffffff) < 0x7ff00000)) &&
         ((local_80 & 0x7fffffff) != 0x7ff00000)) && ((local_80 & 0x7fffffff) < 0x7ff00000)))) {
                    /* Unresolved local var: f64 boxed_a@[???]
                       Unresolved local var: f64 boxed_b@[???] */
      dVar7 = 1.0;
      if (((ulonglong)lhs_real & 0xffffffff) != 0 || (local_68 & 0x7fffffff) != 0x7ff00000) {
        dVar7 = 0.0;
      }
                    /* Unresolved local var: u64 sign_bit_mask@[???] */
      if (((ulonglong)lhs_real & 0x8000000000000000) == 0) {
        dVar7 = ABS(dVar7);
      }
      else {
        dVar7 = (double)((ulonglong)dVar7 | 0x8000000000000000);
      }
      dVar8 = 1.0;
      if (((ulonglong)lhs_imag & 0xffffffff) != 0 || (local_70 & 0x7fffffff) != 0x7ff00000) {
        dVar8 = 0.0;
      }
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      if (((ulonglong)lhs_imag & 0x8000000000000000) == 0) {
        dVar8 = ABS(dVar8);
      }
      else {
        dVar8 = (double)((ulonglong)dVar8 | 0x8000000000000000);
      }
      dVar8 = (dVar8 * (double)rhs_real - dVar7 * (double)rhs_imag) * INFINITY;
    }
    else {
      local_88 = (uint)((ulonglong)ABS((double)lhs_real) >> 0x20);
      if ((((uVar6 & 0xffffffff) != 0x7fffffff) || (local_88 == 0x7ff00000)) ||
         (0x7fefffff < local_88)) goto LAB_0006995c;
      local_90 = (uint)((ulonglong)ABS((double)lhs_imag) >> 0x20);
      if ((local_90 == 0x7ff00000) || (0x7fefffff < local_90)) goto LAB_0006995c;
                    /* Unresolved local var: f64 boxed_c@[???]
                       Unresolved local var: f64 boxed_d@[???]
                       Unresolved local var: u64 remove_sign@[???] */
      dVar7 = 1.0;
      if (((ulonglong)rhs_real & 0xffffffff) != 0 || (local_78 & 0x7fffffff) != 0x7ff00000) {
        dVar7 = 0.0;
      }
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      if (((ulonglong)rhs_real & 0x8000000000000000) == 0) {
        dVar7 = ABS(dVar7);
      }
      else {
        dVar7 = (double)((ulonglong)dVar7 | 0x8000000000000000);
      }
                    /* Unresolved local var: u64 remove_sign@[???] */
      dVar8 = 1.0;
      if (((ulonglong)rhs_imag & 0xffffffff) != 0 || (local_80 & 0x7fffffff) != 0x7ff00000) {
        dVar8 = 0.0;
      }
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
      if (((ulonglong)rhs_imag & 0x8000000000000000) == 0) {
        dVar8 = ABS(dVar8);
      }
      else {
        dVar8 = (double)((ulonglong)dVar8 | 0x8000000000000000);
      }
      dVar8 = ((double)lhs_imag * dVar7 - (double)lhs_real * dVar8) * 0.0;
    }
  }
  else {
                    /* Unresolved local var: u64 sign_bit_mask@[???]
                       Unresolved local var: u64 sgn@[???] */
    if (((ulonglong)rhs_real & 0x8000000000000000) == 0) {
      pfVar4 = (float *)&DAT_00010394;
    }
    else {
      pfVar4 = (float *)&DAT_00010280;
    }
    dVar8 = (double)lhs_imag * (double)*pfVar4;
  }
  pcVar5 = (compiler_rt_complexAbi_f64_compiler_rt_hardFloatAbi_f64___Abi *)auStack_50;
LAB_0006995c:
  pcVar5->real = (f64)dVar8;
  return pcVar5;
}

