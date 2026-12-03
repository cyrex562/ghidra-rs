
void tanq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  ulonglong *puVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  f128 in_q0;
  f128 in_q1;
  ulonglong in_d16;
  ulonglong in_d17;
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint local_98;
  uint uStack_94;
  ulonglong local_88;
  ulonglong uStack_80;
  uint local_58;
  uint local_54;
  u64 local_48;
  ulonglong uStack_40;
  ulonglong local_38;
  ulonglong uStack_30;
  
  local_48 = x.hi;
  uStack_94 = x.hi._4_4_;
  uVar4 = (uint)x.hi;
  puVar1 = (ulonglong *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[DW_OP_breg2(r2):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
                    /* Unresolved local var: f128[2] y@[DW_OP_breg13(sp): +64]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
  local_98 = uVar4;
  local_58 = uVar4;
  local_54 = uStack_94;
  if (uVar2 == 0x7fff) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    uStack_40 = CONCAT44(in_stack_00000004,in_stack_00000000) ^ 0x8000000000000000;
    add_f128(in_q0,in_q1);
    *puVar1 = local_38;
    puVar1[1] = uStack_30;
    return;
  }
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  uVar3 = in_stack_00000004 & 0x7fffffff;
  if (uVar3 < 0x7fff0000 ||
      0x7fff0000 - uVar3 < (uint)(-in_stack_00000000 < (uint)(-uStack_94 < (uint)(uVar4 == 0)))) {
    if (uVar3 < 0x3ffe9220 &&
        (uint)(0xb54442d1 < in_stack_00000000 ||
              in_stack_00000000 + 0x4abbbd2f <
              (uint)(0x8469898c < uStack_94 || uStack_94 + 0x7b967674 < (uint)(0xc51701b7 < uVar4)))
        <= uVar3 + 0xc0016de1) {
      puVar5 = (uint *)(DAT_0002dd24 + 0x2db68);
    }
    else {
      puVar5 = (uint *)(DAT_0002dd28 + 0x2db90);
      if ((uVar4 == 0xc51701b8 && in_stack_00000000 == 0xb54442d1) &&
          (uStack_94 == 0x8469898c && uVar3 == 0x3ffe921f)) {
        puVar5 = (uint *)(DAT_0002dd2c + 0x2db98);
      }
    }
  }
  else {
    puVar5 = (uint *)(DAT_0002dd20 + 0x2db28);
  }
  if ((~*puVar5 & 0x80000000) == 0 && (~puVar5[1] & 1) == 0) {
    if (uVar2 < 0x3fc7) {
      if (uVar2 == 0) {
        b.lo._4_4_ = in_stack_00000004;
        b.lo._0_4_ = in_stack_00000000;
        b.hi = 0;
        a.hi = local_48;
        a.lo = ZEXT48(&local_48);
        __multf3(a,b);
        local_38 = in_d16;
        uStack_30 = in_d17;
      }
      else {
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
        local_48 = DAT_0002dd10;
        uStack_40 = DAT_0002dd18;
        add_f128(in_q0,in_q1);
        local_88 = local_38;
        uStack_80 = uStack_30;
      }
      *puVar1 = local_38 & 0xffff0000ffff0000 | (ulonglong)uVar4 & 0xffff;
      puVar1[1] = uStack_30 & 0xffff0000ffff0000 | (ulonglong)in_stack_00000000 & 0xffff;
      return;
    }
  }
  else {
    rem_pio2l__func_42(in_q0,(f128 (*) [2])&local_98);
  }
  tanq((i32)&local_38);
  *puVar1 = local_38;
  puVar1[1] = uStack_30;
  return;
}

