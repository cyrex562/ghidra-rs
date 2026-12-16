
compiler_rt_f80__struct_2_Abi *
__floatuneixf(compiler_rt_f80__struct_2_Abi *__return_storage_ptr__,u8 *a,usize bits)

{
  uint uVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  longlong lVar7;
  u8 *puVar8;
  u64 in_stack_ffffff78;
  compiler_rt_f80__struct_2_Abi local_80;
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
    uVar3 = 1;
  }
  else {
    uVar3 = (ulonglong)
            (uint)(1 << (0x20U - (int)LZCOUNT(((uint)(((ulonglong)bits + 7 & 0xffffffff) >> 3) &
                                              0x3fff) - 1 & 0xffff) & 0x3f)) & 0x1ffff;
    if (7 < uVar3) {
      uVar3 = 8;
    }
  }
  uVar4 = (((ulonglong)(bits >> 3) & 0x1fff) - (ulonglong)((bits & 7) == 0)) + uVar3 & -uVar3;
  uVar3 = (uVar4 & 0xffffffff) >> 2 & 0x3fff;
                    /* Unresolved local var: usize clrsb@[???]
                       Unresolved local var: usize active_bits@[???]
                       Unresolved local var: usize exponent@[???]
                       Unresolved local var: usize exponent_limb@[???]
                       Unresolved local var: bool sticky@[???] */
  if ((uint)uVar3 < 2) {
    if (uVar3 == 0) {
      local_38 = 0;
      local_40._0_4_ = 0;
      local_40._4_4_ = (compiler_rt_f80__struct_2_Abi *)0x0;
      goto LAB_00075de8;
    }
    if (uVar3 == 1) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u32[1] low_to_high@[???]
                       Unresolved local var: u32 int@[???] */
      __floatunsixf((compiler_rt_f80__struct_2_Abi *)local_70,*(u32 *)a);
      local_40._4_4_ = local_70._4_4_;
      local_40._0_4_ = local_70._0_4_;
      local_38 = local_68;
      goto LAB_00075de8;
    }
  }
  else {
    if ((uint)uVar3 == 2) {
      __floatundixf((compiler_rt_f80__struct_2_Abi *)local_60,in_stack_ffffff78);
      local_40._4_4_ = local_60._4_4_;
      local_40._0_4_ = local_60._0_4_;
      local_38 = local_58;
      goto LAB_00075de8;
    }
    if (uVar3 == 3) {
      __floatuntixf((compiler_rt_f80__struct_2_Abi *)local_50,(u128 *)a);
      local_40._4_4_ = local_50._4_4_;
      local_40._0_4_ = local_50._0_4_;
      local_38 = local_48;
      goto LAB_00075de8;
    }
    if (uVar3 == 4) {
                    /* Unresolved local var: usize limbs_len@[???]
                       Unresolved local var: u128 int@[???]
                       Unresolved local var: u64 int@[???]
                       Unresolved local var: u32[3] low_to_high@[???]
                       Unresolved local var: u96 int@[???] */
      __floatuntixf((compiler_rt_f80__struct_2_Abi *)local_40,(u128 *)a);
      goto LAB_00075de8;
    }
  }
  uVar4 = uVar4 & 0xffff;
  lVar5 = 0;
                    /* Unresolved local var: usize clsb@[???] */
  if (uVar4 != 0) {
    lVar7 = ZEXT48(a) - 4;
    do {
                    /* Unresolved local var: u32 l@[???] */
      uVar3 = uVar3 - 1;
      lVar7 = lVar7 + 4;
      lVar5 = LZCOUNT(*(int *)lVar7) + lVar5;
      if (*(int *)lVar7 != 0) break;
    } while ((uVar3 & 0xffffffff) != 0);
  }
  uVar6 = uVar4 * 8 - lVar5;
  uVar3 = 0;
  if (0x41 < uVar6) {
    uVar3 = uVar6 - 0x42;
  }
  uVar6 = (uVar3 & 0xffffffff) >> 5;
  if (uVar6 != 0) {
    lVar5 = ZEXT48(a) + uVar4;
    do {
      lVar5 = lVar5 + -4;
      if (*(int *)lVar5 != 0) break;
      uVar6 = uVar6 - 1;
    } while (uVar6 != 0);
  }
  puVar8 = (u8 *)0x1;
  if (uVar4 != 0) {
    puVar8 = a;
  }
                    /* Unresolved local var: usize bit_count@[???]
                       Unresolved local var: u3 bit_shift@[DW_OP_breg29(r29): 0; DW_OP_stack_value]
                       Unresolved local var: usize byte_count@[???]
                       Unresolved local var: usize load_size@[???]
                       Unresolved local var: u3 load_tail_bits@[???]
                       Unresolved local var: usize end@[???]
                       Unresolved local var: u66 val@[???] */
  iVar2 = (int)uVar4 - (int)((uVar3 & 0xffffffff) >> 3);
  uVar4 = (ulonglong)puVar8[iVar2 + -6] << 0x18 | (ulonglong)puVar8[iVar2 + -7] << 0x10;
  uVar6 = uVar4 | (ulonglong)puVar8[iVar2 + -8] << 8;
  uVar1 = (uint)uVar3 & 7;
  __floatuntixf(&local_80,
                (u128 *)(((uint)uVar6 & 0xff0000 |
                         (uint)puVar8[iVar2 + -5] |
                         (uint)(uVar6 << 0x10) | (uint)(uVar4 >> 0x10) & 0xff00ff00) <<
                         (0x20 - uVar1 & 0x3f) | *(uint *)(puVar8 + iVar2 + -4) >> uVar1));
  local_28 = local_80.exponent;
  local_26 = local_80._10_4_;
  local_22 = local_80._14_2_;
  local_2c = local_80.mantissa._4_4_;
  local_30 = local_80.mantissa._0_4_;
  ldexp__func_42((f80 *)&local_20,(i32)&local_30);
  local_40._4_4_ = local_1c;
  local_40._0_4_ = local_20;
  local_38 = local_18;
LAB_00075de8:
  *(undefined4 *)((int)&__return_storage_ptr__->mantissa + 4) = local_40._4_4_;
  *(undefined4 *)&__return_storage_ptr__->mantissa = local_40._0_4_;
  __return_storage_ptr__->exponent = local_38;
  return (compiler_rt_f80__struct_2_Abi *)local_40._4_4_;
}

