
compiler_rt_f80__struct_2_Abi *
__floateixf(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,u8 *a,usize bits)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  u8 *puVar9;
  longlong lVar10;
  ulonglong uVar11;
  longlong lVar12;
  i64 in_stack_ffffff58;
  compiler_rt_f80__struct_2_Abi local_a0;
  undefined4 local_90;
  int local_8c [7];
  undefined1 local_70 [8];
  u16 local_68;
  undefined1 local_60 [8];
  u16 local_58;
  undefined1 local_50 [8];
  u16 local_48;
  undefined1 local_40 [8];
  u16 local_38;
  undefined4 local_30;
  undefined4 local_2c;
  u16 local_28;
  undefined4 local_26;
  undefined2 local_22;
  undefined4 local_20;
  compiler_rt_f80__struct_2_Abi *local_1c;
  u16 local_18;
  
                    /* Unresolved local var: u16 byte_size@[???] */
                    /* Unresolved local var: u16 previous_aligned@[???] */
  if (bits == 0) {
    uVar6 = 1;
  }
  else {
    uVar6 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar6) {
      uVar6 = 8;
    }
  }
  uVar8 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar6 & -uVar6;
  uVar6 = (uVar8 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar6 < 2) {
    if (uVar6 == 0) {
      local_38 = 0;
      local_40._0_4_ = 0;
      local_40._4_4_ = (compiler_rt_f80__struct_2_Abi *)0x0;
      goto LAB_000781ac;
    }
    if (uVar6 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: i32 int@[???] */
      __floatsixf((compiler_rt_f80__struct_2_Abi *)local_70,*(i32 *)a);
      local_40._4_4_ = local_70._4_4_;
      local_40._0_4_ = local_70._0_4_;
      local_38 = local_68;
      goto LAB_000781ac;
    }
  }
  else {
    if ((uint)uVar6 == 2) {
      __floatdixf((compiler_rt_f80__struct_2_Abi *)local_60,in_stack_ffffff58);
      local_40._4_4_ = local_60._4_4_;
      local_40._0_4_ = local_60._0_4_;
      local_38 = local_58;
      goto LAB_000781ac;
    }
    if (uVar6 == 3) {
      __floattixf((compiler_rt_f80__struct_2_Abi *)local_50,(i128 *)a);
      local_40._4_4_ = local_50._4_4_;
      local_40._0_4_ = local_50._0_4_;
      local_38 = local_48;
      goto LAB_000781ac;
    }
    if (uVar6 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: i128 int@[???]
                       Unresolved local var: i64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: i96 int@[???] */
      __floattixf((compiler_rt_f80__struct_2_Abi *)local_40,(i128 *)a);
      goto LAB_000781ac;
    }
  }
  uVar7 = uVar8 & 0xffff;
  bVar1 = uVar7 != 0;
  lVar10 = 0;
                    /* Unresolved local var: u32 sign_bits@[???]
                       Unresolved local var: usize clsb@[???] */
  if (bVar1) {
    lVar12 = ZEXT48(a) - 4;
    lVar10 = 0;
                    /* Unresolved local var: usize limb_index@[???]
                       Unresolved local var: u32 l@[???] */
    do {
      uVar6 = uVar6 - 1;
      lVar12 = lVar12 + 4;
      lVar10 = LZCOUNT(*(uint *)lVar12 ^ *(int *)a >> 0x1f) + lVar10;
      if (*(uint *)lVar12 != *(int *)a >> 0x1f) break;
    } while ((uVar6 & 0xffffffff) != 0);
  }
  uVar11 = (uVar7 << 3 | 1) - lVar10;
  uVar6 = 0;
  if (0x42 < uVar11) {
    uVar6 = uVar11 - 0x43;
  }
  uVar11 = (uVar6 & 0xffffffff) >> 5;
  if (uVar11 != 0) {
    lVar10 = ZEXT48(a) + (uVar8 & 0xfffc);
    do {
      lVar10 = lVar10 + -4;
      if (*(int *)lVar10 != 0) {
        puVar9 = (u8 *)0x1;
        if (bVar1) goto LAB_00078060;
        goto LAB_00078064;
      }
      uVar11 = uVar11 - 1;
    } while (uVar11 != 0);
  }
  puVar9 = (u8 *)0x1;
  if (bVar1) {
LAB_00078060:
    puVar9 = a;
  }
LAB_00078064:
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u3 bit_shift@[???]
                       Unresolved local var: u67 val@[???] */
  iVar4 = (int)uVar7 - (int)((uVar6 & 0xffffffff) >> 3);
                    /* Unresolved local var: u72 little_val@[???] */
  uVar2 = (uint)(puVar9[iVar4 + -9] >> (int)(uVar6 & 7));
  if (5 < (uVar6 & 7)) {
                    /* Unresolved local var: u67 tail_byte@[???]
                       Unresolved local var: u7 tail_bits@[???] */
    local_8c[6] = 0;
    local_8c[5] = 0;
    local_8c[4] = 0;
    local_8c[3] = 0;
    local_8c[1] = 0;
    local_8c[0] = 0;
    local_90 = 0;
    uVar6 = 0x43 - (uVar6 + 3 & 7);
    uVar5 = (uint)((uVar6 & 0xffffffff) >> 3) & 0xc;
    local_8c[2] = (int)puVar9[iVar4 + -10];
    uVar3 = (uint)uVar6 & 0x1f;
    uVar2 = *(int *)((int)local_8c + uVar5) << uVar3 |
            *(uint *)((int)local_8c + uVar5 + 4) >> (0x20 - uVar3 & 0x3f) | uVar2;
  }
  __floattixf(&local_a0,(i128 *)(uVar2 & 7));
  local_28 = local_a0.exponent;
  local_26 = local_a0._10_4_;
  local_22 = local_a0._14_2_;
  local_2c = local_a0.mantissa._4_4_;
  local_30 = local_a0.mantissa._0_4_;
  ldexp__func_42((f80 *)&local_20,(i32)&local_30);
  local_40._4_4_ = local_1c;
  local_40._0_4_ = local_20;
  local_38 = local_18;
LAB_000781ac:
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_40._4_4_;
  *(undefined4 *)&__return_storage_ptr__->mantissa = local_40._0_4_;
  __return_storage_ptr__->exponent = local_38;
  return (compiler_rt_f80__struct_2_Abi *)local_40._4_4_;
}

