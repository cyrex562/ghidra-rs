
void cosq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  undefined8 *puVar1;
  uint uVar2;
  uint *puVar3;
  undefined8 *puVar4;
  uint uVar5;
  undefined1 in_q0 [16];
  f128 in_q1;
  uint in_stack_00000000;
  uint in_stack_00000004;
  uint local_a8;
  uint local_a4;
  undefined8 uStack_78;
  undefined4 local_70;
  uint uStack_6c;
  undefined8 local_68;
  undefined4 local_60;
  uint uStack_5c;
  u64 local_58;
  undefined8 local_50;
  uint local_48;
  uint local_44;
  uint local_3c;
  undefined8 local_38;
  undefined4 local_30;
  uint local_2c;
  
  local_a4 = x.hi._4_4_;
  local_a8 = (uint)x.hi;
  puVar1 = (undefined8 *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: f128[2] y@[DW_OP_breg13(sp): +32]
                       Unresolved local var: u16 se@[???]
                       Unresolved local var: i32 n@[???] */
  uVar2 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
  if (uVar2 == 0x7fff) {
    local_3c = in_stack_00000004 ^ 0x80000000;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
    local_50 = CONCAT44(in_stack_00000004,in_stack_00000000);
    local_58 = x.hi;
LAB_000470f8:
    local_48 = local_a8;
    local_44 = local_a4;
    add_f128((f128)in_q0,in_q1);
    *puVar1 = local_38;
    puVar1[1] = CONCAT44(local_2c,local_30);
    return;
  }
                    /* Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  uVar5 = in_stack_00000004 & 0x7fffffff;
  if (uVar5 < 0x7fff0000 ||
      0x7fff0000 - uVar5 < (uint)(-in_stack_00000000 < (uint)(-local_a4 < (uint)(local_a8 == 0)))) {
    if (uVar5 < 0x3ffe9220 &&
        (uint)(0xb54442d1 < in_stack_00000000 ||
              in_stack_00000000 + 0x4abbbd2f <
              (uint)(0x8469898c < local_a4 || local_a4 + 0x7b967674 < (uint)(0xc51701b7 < local_a8))
              ) <= uVar5 + 0xc0016de1) {
      puVar3 = (uint *)(DAT_00047334 + 0x4718c);
    }
    else {
      puVar3 = (uint *)(DAT_00047338 + 0x471b4);
      if ((local_a8 == 0xc51701b8 && in_stack_00000000 == 0xb54442d1) &&
          (local_a4 == 0x8469898c && uVar5 == 0x3ffe921f)) {
        puVar3 = (uint *)(DAT_0004733c + 0x471bc);
      }
    }
  }
  else {
    puVar3 = (uint *)(DAT_00047330 + 0x4714c);
  }
  if ((~*puVar3 & 0x80000000) == 0 && (~puVar3[1] & 1) == 0) {
    if (0x3f8e < uVar2) {
      cosq((f128)in_q0);
      *puVar1 = local_38;
      puVar1[1] = CONCAT44(local_2c,local_30);
      return;
    }
    local_58 = DAT_00047320;
    local_50 = DAT_00047328;
    local_3c = in_stack_00000004;
    goto LAB_000470f8;
  }
  puVar4 = &uStack_78;
  uVar2 = rem_pio2l__func_42((f128)in_q0,(f128 (*) [2])&local_a8);
  switch(uVar2 & 3) {
  case 0:
    cosq((f128)in_q0);
    local_60 = local_70;
    uStack_5c = uStack_6c;
    goto LAB_0004730c;
  case 1:
    sinq((f128)in_q0,(i32)&local_38);
    break;
  case 2:
    cosq((f128)in_q0);
    break;
  case 3:
    sinq((f128)in_q0,(i32)&local_68);
    puVar4 = &local_68;
    goto LAB_0004730c;
  }
  puVar4 = &local_38;
  uStack_5c = local_2c ^ 0x80000000;
  local_60 = local_30;
LAB_0004730c:
  *puVar1 = *puVar4;
  puVar1[1] = CONCAT44(uStack_5c,local_60);
  return;
}

