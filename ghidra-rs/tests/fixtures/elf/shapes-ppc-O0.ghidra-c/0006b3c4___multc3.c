
/* WARNING: Removing unreachable block (ram,0x0006b8c8) */
/* WARNING: Removing unreachable block (ram,0x0006be5c) */
/* WARNING: Removing unreachable block (ram,0x0006c1fc) */
/* WARNING: Removing unreachable block (ram,0x0006c188) */
/* WARNING: Removing unreachable block (ram,0x0006be40) */
/* WARNING: Removing unreachable block (ram,0x0006b8ec) */
/* WARNING: Removing unreachable block (ram,0x0006c1b0) */
/* WARNING: Removing unreachable block (ram,0x0006c1d8) */

compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *
__multc3(compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *__return_storage_ptr__,
        compiler_rt_f128__struct_0_Abi__struct_1 *lhs_real,
        compiler_rt_f128__struct_0_Abi__struct_1 *lhs_imag,
        compiler_rt_f128__struct_0_Abi__struct_1 *rhs_real,
        compiler_rt_f128__struct_0_Abi__struct_1 *rhs_imag)

{
  bool bVar1;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___00;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar2;
  compiler_rt_f128__struct_0_Abi__struct_1 *__return_storage_ptr___01;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar3;
  compiler_rt_f128__struct_0_Abi__struct_1 *a;
  compiler_rt_comparef_Order cVar4;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar5;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar6;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar7;
  compiler_rt_f128__struct_0_Abi__struct_1 *a_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar8;
  compiler_rt_f128__struct_0_Abi__struct_1 *b;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar9;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar10;
  compiler_rt_f128__struct_0_Abi__struct_1 *b_00;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar11;
  int iVar12;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar13;
  int iVar14;
  uint *puVar15;
  undefined4 *puVar16;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r8;
  compiler_rt_f128__struct_0_Abi__struct_1 *in__r9;
  int in__r10;
  uint uVar17;
  undefined4 *puVar18;
  undefined4 *puVar19;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar20;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar21;
  compiler_rt_f128__struct_0_Abi__struct_1 *b_01;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar22;
  compiler_rt_f128__struct_0_Abi__struct_1 *pcVar23;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000008;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_0000000c;
  int in_stack_00000010;
  int in_stack_00000014;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_00000018;
  compiler_rt_f128__struct_0_Abi__struct_1 *in_stack_0000001c;
  int in_stack_00000020;
  int in_stack_00000024;
  int local_220;
  compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *local_218;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_210;
  int local_20c;
  int local_208;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_204;
  compiler_rt_f128__struct_0_Abi__struct_1 *local_1fc;
  undefined4 local_78 [2];
  undefined4 local_70 [2];
  undefined4 local_68 [2];
  undefined4 auStack_60 [2];
  undefined4 auStack_58 [2];
  undefined4 auStack_50 [20];
  
  pcVar6 = lhs_real;
  pcVar9 = lhs_imag;
  pcVar5 = rhs_real;
                    /* Unresolved local var: f128 d@[???]
                       Unresolved local var: f128 a@[???]
                       Unresolved local var: f128 c@[???]
                       Unresolved local var: f128 b@[???]
                       Unresolved local var: f128 ac@[???]
                       Unresolved local var: f128 bd@[???]
                       Unresolved local var: f128 ad@[???]
                       Unresolved local var: f128 bc@[???] */
  __return_storage_ptr___00 = __multf3(&__return_storage_ptr__->real,lhs_real,lhs_imag);
  pcVar7 = in__r8;
  pcVar10 = in__r9;
  iVar12 = in__r10;
  pcVar2 = __multf3(rhs_imag,in__r8,in__r9);
  local_220 = in_stack_00000020;
  a_00 = lhs_real;
  b_00 = lhs_imag;
  pcVar13 = rhs_real;
  __return_storage_ptr___01 = __multf3(&__return_storage_ptr__->real,lhs_real,lhs_imag);
  local_20c = in_stack_00000010;
  local_208 = in_stack_00000014;
  pcVar8 = in__r8;
  pcVar11 = in__r9;
  iVar14 = in__r10;
  pcVar3 = __multf3(rhs_imag,in__r8,in__r9);
  b = pcVar6;
  pcVar22 = pcVar9;
  pcVar23 = pcVar5;
  local_218 = (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)
              __subtf3(__return_storage_ptr___00,pcVar6,pcVar9);
  b_01 = a_00;
  pcVar20 = b_00;
  pcVar21 = pcVar13;
  a = __addtf3(__return_storage_ptr___01,a_00,b_00);
  cVar4 = __cmptf2((compiler_rt_f128__struct_0_Abi__struct_1 *)local_218,b);
  puVar18 = auStack_60;
  puVar16 = auStack_58;
  puVar19 = auStack_50;
  if ((cVar4 == eq) || (cVar4 = __cmptf2(a,b_01), cVar4 == eq)) goto LAB_0006bd94;
                    /* Unresolved local var: bool recalc@[???] */
  if ((rhs_real == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
      lhs_real == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) &&
      (lhs_imag == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
      ((uint)__return_storage_ptr__ & 0x7fffffff) == 0x7fff0000)) {
    uVar17 = 0x3fff0000;
    if ((in__r10 != 0 || in__r8 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
        (in__r9 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
        ((uint)rhs_imag & 0x7fffffff) != 0x7fff0000)) {
      uVar17 = 0;
    }
    puVar15 = &__anon_939529794;
LAB_0006b744:
    local_210 = (compiler_rt_f128__struct_0_Abi__struct_1 *)puVar15[1];
    local_204 = (compiler_rt_f128__struct_0_Abi__struct_1 *)puVar15[2];
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    __return_storage_ptr__ =
         (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)
         (*puVar15 & 0x7fffffff | (int)__return_storage_ptr__ >> 0x1f & 0x80000000U);
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_1fc = (compiler_rt_f128__struct_0_Abi__struct_1 *)
                (uVar17 | (int)rhs_imag >> 0x1f & 0x80000000U);
    in__r8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    cVar4 = __cmptf2(in_stack_00000008,in_stack_0000000c);
    if (cVar4 != eq) {
      in_stack_00000008 =
           (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)in_stack_00000008 & 0x80000000);
      in_stack_0000000c = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      local_208 = 0;
      local_20c = 0;
    }
    cVar4 = __cmptf2(in_stack_00000018,in_stack_0000001c);
    if (cVar4 != eq) {
      in_stack_0000001c = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      in_stack_00000018 =
           (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)in_stack_00000018 & 0x80000000);
      in_stack_00000024 = 0;
      in_stack_00000020 = 0;
    }
    in__r9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    bVar1 = true;
    local_220 = in_stack_00000020;
  }
  else {
    if ((in__r10 == 0 && in__r8 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) &&
        (in__r9 == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 &&
        ((uint)rhs_imag & 0x7fffffff) == 0x7fff0000)) {
      uVar17 = 0x3fff0000;
      puVar15 = &__anon_939529726;
      goto LAB_0006b744;
    }
    bVar1 = false;
    local_210 = lhs_real;
    local_204 = lhs_imag;
    local_1fc = rhs_imag;
  }
                    /* Unresolved local var: u128 remove_sign@[???] */
  if (((local_208 == 0 && in_stack_0000000c == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) &&
       (local_20c == 0 && ((uint)in_stack_00000008 & 0x7fffffff) == 0x7fff0000)) ||
     ((in_stack_00000024 == 0 &&
      in_stack_0000001c == (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) &&
      (local_220 == 0 && ((uint)in_stack_00000018 & 0x7fffffff) == 0x7fff0000))) {
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
                    /* Unresolved local var: u128 sgn@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    cVar4 = __cmptf2(&__return_storage_ptr__->real,local_210);
    if (cVar4 != eq) {
      local_204 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      local_210 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      __return_storage_ptr__ =
           (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)
           ((uint)__return_storage_ptr__ & 0x80000000);
    }
    cVar4 = __cmptf2(local_1fc,in__r8);
    if (cVar4 != eq) {
      in__r8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      local_1fc = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)local_1fc & 0x80000000);
      in__r9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    }
  }
  else if (!bVar1) {
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
                    /* Unresolved local var: u128 remove_sign@[???] */
    if (((((pcVar5 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
           pcVar6 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
           (pcVar9 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
           ((uint)__return_storage_ptr___00 & 0x7fffffff) != 0x7fff0000)) &&
         ((iVar12 != 0 || pcVar7 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
          (pcVar10 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
          ((uint)pcVar2 & 0x7fffffff) != 0x7fff0000))) &&
        ((pcVar13 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
         a_00 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
         (b_00 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
         ((uint)__return_storage_ptr___01 & 0x7fffffff) != 0x7fff0000))) &&
       ((iVar14 != 0 || pcVar8 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0) ||
        (pcVar11 != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 ||
        ((uint)pcVar3 & 0x7fffffff) != 0x7fff0000))) goto LAB_0006bd94;
    cVar4 = __cmptf2(&__return_storage_ptr__->real,local_210);
    if (cVar4 != eq) {
      local_204 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      local_210 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      __return_storage_ptr__ =
           (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)
           ((uint)__return_storage_ptr__ & 0x80000000);
    }
    cVar4 = __cmptf2(local_1fc,in__r8);
    if (cVar4 != eq) {
      local_1fc = (compiler_rt_f128__struct_0_Abi__struct_1 *)((uint)local_1fc & 0x80000000);
      in__r8 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
      in__r9 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
    }
    __cmptf2(in_stack_00000008,in_stack_0000000c);
    __cmptf2(in_stack_00000018,in_stack_0000001c);
  }
  pcVar6 = local_210;
  pcVar9 = local_204;
  pcVar5 = __multf3(&__return_storage_ptr__->real,local_210,local_204);
  __multf3(local_1fc,in__r8,in__r9);
  __subtf3(pcVar5,pcVar6,pcVar9);
  pcVar22 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  pcVar23 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  local_218 = (compiler_rt_complexAbi_f128_compiler_rt_f128__struct_0__Abi *)
              __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff0000,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
                       (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
  pcVar6 = __multf3(&__return_storage_ptr__->real,local_210,local_204);
  __multf3(local_1fc,in__r8,in__r9);
  __addtf3(pcVar6,local_210,local_204);
  b_01 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  pcVar20 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  pcVar21 = (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  a = __multf3((compiler_rt_f128__struct_0_Abi__struct_1 *)0x7fff0000,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0,
               (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0);
  puVar18 = local_78;
  puVar16 = local_70;
  puVar19 = local_68;
LAB_0006bd94:
  *puVar19 = pcVar22;
  puVar19[1] = pcVar23;
  *puVar16 = a;
  puVar16[1] = b_01;
  *puVar18 = pcVar20;
  puVar18[1] = pcVar21;
  return local_218;
}

