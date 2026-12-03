
void sinq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  compiler_rt_f128__struct_0_Abi__struct_1 b;
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  uint uVar6;
  undefined1 in_q0 [16];
  f128 in_q1;
  compiler_rt_f128__struct_0_Abi__struct_1 a;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint local_b8;
  uint uStack_b4;
  undefined8 local_a8;
  undefined8 uStack_a0;
  uint local_78;
  uint uStack_74;
  uint local_70;
  uint uStack_6c;
  uint local_68;
  uint uStack_64;
  uint local_60;
  uint uStack_5c;
  uint local_58;
  uint uStack_54;
  u64 local_48;
  ulonglong uStack_40;
  undefined8 local_38;
  undefined8 local_30;
  
  local_48 = x.hi;
  uVar6 = x.hi._4_4_;
  uVar4 = (uint)x.hi;
  puVar1 = (uint *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[DW_OP_breg6(r6):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
                    /* Unresolved local var: f128[2] y@[DW_OP_breg13(sp): +64]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
  local_b8 = uVar4;
  uStack_b4 = uVar6;
  local_58 = uVar4;
  uStack_54 = uVar6;
  if (uVar2 == 0x7fff) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    uStack_40 = CONCAT44(in_stack_00000004,in_stack_00000000) ^ 0x8000000000000000;
    add_f128((f128)in_q0,in_q1);
  }
  else {
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    uVar3 = in_stack_00000004 & 0x7fffffff;
    if (uVar3 < 0x7fff0000 ||
        0x7fff0000 - uVar3 < (uint)(-in_stack_00000000 < (uint)(-uVar6 < (uint)(uVar4 == 0)))) {
      if (uVar3 < 0x3ffe9220 &&
          (uint)(0xb54442d1 < in_stack_00000000 ||
                in_stack_00000000 + 0x4abbbd2f <
                (uint)(0x8469898c < uVar6 || uVar6 + 0x7b967674 < (uint)(0xc51701b7 < uVar4))) <=
          uVar3 + 0xc0016de1) {
        puVar5 = (uint *)(DAT_00037bb4 + 0x37978);
      }
      else {
        puVar5 = (uint *)(DAT_00037bbc + 0x379a4);
        if ((uVar4 == 0xc51701b8 && in_stack_00000000 == 0xb54442d1) &&
            (uVar6 == 0x8469898c && uVar3 == 0x3ffe921f)) {
          puVar5 = (uint *)(DAT_00037bb8 + 0x3799c);
        }
      }
    }
    else {
      puVar5 = (uint *)(DAT_00037bb0 + 0x37938);
    }
    if ((~*puVar5 & 0x80000000) != 0 || (~puVar5[1] & 1) != 0) {
      uVar2 = rem_pio2l__func_42((f128)in_q0,(f128 (*) [2])&local_b8);
      switch(uVar2 & 3) {
      case 0:
        sinq((f128)in_q0,(i32)&local_78);
        *puVar1 = local_78;
        puVar1[1] = uStack_74;
        puVar1[2] = local_70;
        puVar1[3] = uStack_6c;
        return;
      case 1:
        cosq((f128)in_q0);
        *puVar1 = local_68;
        puVar1[1] = uStack_64;
        puVar1[2] = local_60;
        puVar1[3] = uStack_5c;
        return;
      case 2:
        sinq((f128)in_q0,(i32)&local_38);
        break;
      case 3:
        cosq((f128)in_q0);
      }
      *puVar1 = (uint)local_38;
      puVar1[1] = local_38._4_4_;
      puVar1[2] = (uint)local_30;
      puVar1[3] = local_30._4_4_ ^ 0x80000000;
      return;
    }
    if (uVar2 < 0x3fc7) {
      if (uVar2 == 0) {
        b.lo._4_4_ = in_stack_00000004;
        b.lo._0_4_ = in_stack_00000000;
        b.hi = 0;
        a.hi = local_48;
        a.lo = ZEXT48(&local_48);
        __multf3(a,b);
      }
      else {
        local_48 = DAT_00037ba0;
        uStack_40 = DAT_00037ba8;
        add_f128((f128)in_q0,in_q1);
        local_a8 = local_38;
        uStack_a0 = local_30;
      }
      *puVar1 = uVar4;
      puVar1[1] = uVar6;
      puVar1[2] = in_stack_00000000;
      puVar1[3] = in_stack_00000004;
      return;
    }
    sinq((f128)in_q0,(i32)&local_38);
  }
  *puVar1 = (uint)local_38;
  puVar1[1] = local_38._4_4_;
  puVar1[2] = (uint)local_30;
  puVar1[3] = local_30._4_4_;
  return;
}

