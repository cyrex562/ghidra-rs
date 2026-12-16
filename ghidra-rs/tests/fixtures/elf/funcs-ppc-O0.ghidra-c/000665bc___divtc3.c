
compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *
__divtc3(compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *__return_storage_ptr__,
        compiler_rt_f128__struct_0_Abi__struct_1 *lhs_real,
        compiler_rt_f128__struct_0_Abi__struct_1 *lhs_imag,
        compiler_rt_f128__struct_0_Abi__struct_1 *rhs_real,
        compiler_rt_f128__struct_0_Abi__struct_1 *rhs_imag)

{
  bool bVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar5;
  compiler_rt_comparef_Order cVar6;
  uint uVar7;
  compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *pcVar8;
  longlong lVar9;
  uint uVar10;
  ulonglong uVar11;
  longlong lVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r8;
  uint uVar13;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar14;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___00;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r9;
  int in__r10;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  undefined4 *puVar18;
  undefined4 *puVar19;
  undefined4 uVar20;
  undefined4 *puVar21;
  undefined4 uVar22;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000008;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_0000000c;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000010;
  uint in_stack_00000014;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000018;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_0000001c;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000020;
  int local_258;
  undefined1 local_f8 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_e8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_e4;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_e0;
  undefined1 local_d8 [16];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_c8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_c4;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_c0;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_b8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_b4;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_b0;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_ac;
  compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *local_a8;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_a4;
  undefined4 local_a0;
  undefined4 local_9c;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_98 [4];
  compiler_rt_f128__struct_0_Abi__struct_1 *local_88;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_84;
  undefined4 local_80;
  undefined4 local_7c;
  undefined4 local_78 [2];
  undefined4 local_70 [2];
  undefined4 local_68 [2];
  undefined4 auStack_60 [2];
  undefined4 auStack_58 [2];
  undefined4 auStack_50 [20];
  
  uVar15 = ZEXT48(in_stack_0000000c);
  uVar17 = (ulonglong)in_stack_00000014;
  uVar16 = ZEXT48(in_stack_00000010);
                    /* Unresolved local var: f128 c@[???]
                       Unresolved local var: f128 d@[???]
                       Unresolved local var: f128 a@[???]
                       Unresolved local var: f128 b@[???]
                       Unresolved local var: i32 logbw@[???]
                       Unresolved local var: i32 ilogbw@[???]
                       Unresolved local var: compiler_rt.Complex(f128) result@[???] */
  pcVar2 = fmaxq((compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)in_stack_00000008 & 0x7fffffff),
                 in_stack_0000000c,in_stack_00000010);
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: i32 e@[???] */
  uVar11 = (ulonglong)((uint)pcVar2 >> 0x10) & 0x7fff;
  uVar7 = (uint)pcVar2 & 0x7fffffff;
  if (uVar11 == 0x7fff) {
    if ((uVar16 & 0xffffffff) != 0) {
      uVar17 = uVar16;
    }
    bVar1 = 0x7fff0000 < uVar7;
    if ((uVar7 ^ 0x7fff0000) == 0) {
      bVar1 = uVar15 != 0;
      if (uVar15 != 0) goto LAB_00066750;
LAB_00066728:
      lVar12 = -0x80000000;
      if (uVar17 != 0) goto LAB_000667a8;
    }
    else {
      if (!(uVar15 != 0 || (uVar7 ^ 0x7fff0000) != 0)) goto LAB_00066728;
LAB_00066750:
      lVar12 = -0x80000000;
      if (bVar1) goto LAB_000667a8;
    }
    lVar12 = 0x7fffffff;
LAB_000667a8:
    local_258 = (int)lVar12;
    if (1 < (lVar12 + 0x80000001U & 0xffffffff)) {
      ldexp__func_39((f128 *)&local_e8,(i32)local_f8);
      ldexp__func_39((f128 *)&local_c8,(i32)local_d8);
      in_stack_0000001c = local_c4;
      in_stack_00000020 = local_c0;
      in_stack_00000008 = local_e8;
      in_stack_00000018 = local_c8;
      in_stack_00000010 = local_e0;
      in_stack_0000000c = local_e4;
    }
  }
  else {
    if (((uint)pcVar2 >> 0x10 & 0x7fff) != 0) {
      lVar12 = uVar11 - 0x3fff;
      goto LAB_000667a8;
    }
    if ((uVar17 != 0 || uVar15 != 0) || (uVar16 != 0 || ((uint)pcVar2 & 0x7fffffff) != 0)) {
      if (((uint)pcVar2 & 0x7fffffff) == 0) {
        lVar12 = LZCOUNT((int)uVar15) + 0x20;
        if ((uVar16 & 0xffffffff) == 0) goto LAB_00066790;
LAB_000666c8:
        lVar9 = LZCOUNT((int)uVar16);
        if (uVar15 == 0 && ((uint)pcVar2 & 0x7fffffff) == 0) {
LAB_000667a0:
          lVar12 = lVar9 + 0x40;
        }
      }
      else {
        lVar12 = LZCOUNT(uVar7);
        if ((uVar16 & 0xffffffff) != 0) goto LAB_000666c8;
LAB_00066790:
        lVar9 = LZCOUNT((int)uVar17) + 0x20;
        if (uVar15 == 0 && ((uint)pcVar2 & 0x7fffffff) == 0) goto LAB_000667a0;
      }
      lVar12 = -0x3fef - lVar12;
      goto LAB_000667a8;
    }
    local_258 = -0x80000000;
  }
  pcVar2 = __multf3(in_stack_00000008,in_stack_0000000c,in_stack_00000010);
  __multf3(in_stack_00000018,in_stack_0000001c,in_stack_00000020);
  pcVar3 = __addtf3(pcVar2,in_stack_0000000c,in_stack_00000010);
  pcVar2 = rhs_real;
  pcVar14 = lhs_real;
  pcVar5 = lhs_imag;
  pcVar4 = __multf3(&__return_storage_ptr__->real,lhs_real,lhs_imag);
  __multf3(rhs_imag,in__r8,in__r9);
  pcVar4 = __addtf3(pcVar4,pcVar14,pcVar5);
  local_b8 = __divtf3(pcVar4,pcVar14,pcVar5);
  local_b4 = pcVar14;
  local_b0 = pcVar5;
  local_ac = pcVar2;
  ldexp__func_39((f128 *)&local_a8,(i32)&local_b8);
  pcVar2 = in__r8;
  pcVar14 = in__r9;
  pcVar5 = __multf3(rhs_imag,in__r8,in__r9);
  __multf3(&__return_storage_ptr__->real,lhs_real,lhs_imag);
  pcVar5 = __subtf3(pcVar5,pcVar2,pcVar14);
  local_98[0] = __divtf3(pcVar5,pcVar2,pcVar14);
  ldexp__func_39((f128 *)&local_88,(i32)local_98);
  cVar6 = __cmptf2(&local_a8->real,local_a4);
  puVar19 = auStack_60;
  puVar18 = auStack_58;
  puVar21 = auStack_50;
  pcVar8 = local_a8;
  uVar22 = local_a0;
  uVar20 = local_9c;
  if ((cVar6 == eq) || (cVar6 = __cmptf2(local_88,local_84), cVar6 == eq)) goto LAB_0006726c;
  cVar6 = __cmptf2(pcVar3,in_stack_0000000c);
  if ((cVar6 == eq) &&
     ((cVar6 = __cmptf2(&__return_storage_ptr__->real,lhs_real), cVar6 == eq ||
      (cVar6 = __cmptf2(rhs_imag,in__r8), cVar6 == eq)))) {
                    /* Unresolved local var: u128 sign_bit_mask@[???] */
    pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
             ((uint)in_stack_00000008 & 0x80000000 | 0x7fff0000);
    uVar22 = 0;
    uVar20 = 0;
    pcVar8 = (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)
             __multf3(pcVar2,(compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
  }
  else {
    uVar7 = (uint)__return_storage_ptr__ & 0x7fffffff ^ 0x7fff0000;
    if ((rhs_real == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
        lhs_real == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) &&
        (lhs_imag == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 && uVar7 == 0)) {
                    /* Unresolved local var: u128 remove_sign@[???] */
      if (((uint)in_stack_00000008 & 0x7fff0000) != 0x7fff0000) goto LAB_00066c24;
    }
    else {
                    /* Unresolved local var: u128 remove_sign@[???] */
      if (((in__r10 == 0 && in__r8 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) &&
           (in__r9 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
           ((uint)rhs_imag & 0x7fffffff) == 0x7fff0000)) &&
         (((uint)in_stack_00000008 & 0x7fff0000) != 0x7fff0000)) {
LAB_00066c24:
                    /* Unresolved local var: u128 remove_sign@[???] */
        if (((uint)in_stack_00000018 & 0x7fff0000) != 0x7fff0000) {
          uVar10 = 0x3fff0000;
          uVar13 = 0x3fff0000;
                    /* Unresolved local var: f128 boxed_a@[???]
                       Unresolved local var: f128 boxed_b@[???] */
          if ((rhs_real != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
              lhs_real != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
              (lhs_imag != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || uVar7 != 0)) {
            uVar13 = 0;
          }
                    /* Unresolved local var: u128 sign_bit_mask@[???]
                       Unresolved local var: u128 sgn@[???] */
          pcVar14 = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                    ((uint)__return_storage_ptr__ & 0x80000000 | uVar13);
          pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
                    /* Unresolved local var: u128 remove_sign@[???] */
          if ((in__r10 != 0 || in__r8 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
              (in__r9 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
              ((uint)rhs_imag & 0x7fffffff) != 0x7fff0000)) {
            uVar10 = 0;
          }
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
          __return_storage_ptr___00 =
               (compiler_rt_f128__struct_0_Abi__struct_1 *)(uVar10 | (uint)rhs_imag & 0x80000000);
          pcVar5 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          pcVar4 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          pcVar3 = __multf3(pcVar14,(compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
          __multf3(__return_storage_ptr___00,(compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
          __subtf3(pcVar3,pcVar2,pcVar4);
          uVar22 = 0;
          uVar20 = 0;
          pcVar8 = (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)
                   __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff0000,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
          pcVar3 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
          pcVar2 = __multf3(__return_storage_ptr___00,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                            (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
          __multf3(pcVar14,(compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                   (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
          __subtf3(pcVar2,pcVar5,pcVar3);
          pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff0000;
          goto LAB_0006724c;
        }
      }
    }
    if (((local_258 != 0x7fffffff) || (((uint)__return_storage_ptr__ & 0x7fff0000) == 0x7fff0000))
       || (((uint)rhs_imag & 0x7fff0000) == 0x7fff0000)) goto LAB_0006726c;
    pcVar2 = lhs_real;
    pcVar14 = lhs_imag;
                    /* Unresolved local var: f128 boxed_c@[???]
                       Unresolved local var: f128 boxed_d@[???]
                       Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    pcVar5 = __multf3(&__return_storage_ptr__->real,lhs_real,lhs_imag);
    __multf3(rhs_imag,in__r8,in__r9);
    __addtf3(pcVar5,pcVar2,pcVar14);
    uVar22 = 0;
    uVar20 = 0;
    pcVar8 = (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)
             __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
    pcVar2 = __multf3(rhs_imag,in__r8,in__r9);
    __multf3(&__return_storage_ptr__->real,lhs_real,lhs_imag);
    __subtf3(pcVar2,in__r8,in__r9);
    pcVar2 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  }
LAB_0006724c:
  local_7c = 0;
  local_80 = 0;
  local_84 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  local_88 = __multf3(pcVar2,(compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                      (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
  puVar19 = local_78;
  puVar18 = local_70;
  puVar21 = local_68;
LAB_0006726c:
  *puVar21 = uVar22;
  puVar21[1] = uVar20;
  *puVar18 = local_88;
  puVar18[1] = local_84;
  *puVar19 = local_80;
  puVar19[1] = local_7c;
  return pcVar8;
}

