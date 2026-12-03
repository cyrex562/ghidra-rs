
void floorq(compiler_rt_f128__struct_0_Abi__struct_1 x)

{
  int *piVar1;
  int *piVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  undefined1 in_q0 [16];
  undefined1 in_q1 [16];
  int in_stack_00000000;
  uint in_stack_00000004;
  int local_38;
  int iStack_34;
  undefined8 local_30;
  
  iVar3 = x.hi._4_4_;
  iVar4 = (int)x.hi;
  piVar1 = (int *)x.lo;
                    /* Unresolved local var: u128 e@[???] */
  uVar6 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
  if (uVar6 < 0x406f) {
                    /* Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    uVar5 = in_stack_00000004 & 0x7fffffff;
    if (uVar5 < 0x7fff0000 ||
        0x7fff0000 - uVar5 <
        (uint)((uint)-in_stack_00000000 < (uint)((uint)-iVar3 < (uint)(iVar4 == 0)))) {
      if ((iVar4 == 0 && in_stack_00000000 == 0) && (iVar3 == 0 && uVar5 == 0)) {
        piVar2 = (int *)(DAT_00044014 + 0x43c74);
        uVar5 = *(uint *)(DAT_00044014 + 0x43c78);
      }
      else {
        piVar2 = (int *)(DAT_0004401c + 0x43c58);
        if ((int)in_stack_00000004 < 0) {
          piVar2 = (int *)(DAT_00044018 + 0x43c54);
        }
        uVar5 = piVar2[1];
      }
    }
    else {
      piVar2 = (int *)(DAT_00044010 + 0x43c24);
      uVar5 = *(uint *)(DAT_00044010 + 0x43c28);
    }
    if (((uVar5 & 1) == 0) || (*piVar2 != 0)) {
      if ((int)in_stack_00000004 < 0) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        add_f128((f128)in_q0,(f128)in_q1);
        add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        add_f128((f128)in_q0,(f128)in_q1);
      }
      else {
        add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
        add_f128((f128)in_q0,(f128)in_q1);
      }
      if (uVar6 < 0x3fff) {
        iVar4 = -0x40010000;
        if (-1 < (int)in_stack_00000004) {
          iVar4 = 0;
        }
        *piVar1 = 0;
        piVar1[1] = 0;
        piVar1[2] = 0;
        piVar1[3] = iVar4;
        return;
      }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: i128 bInt@[???] */
      if ((local_30._4_4_ & 0x7fffffff) < 0x7fff0000 ||
          0x7fff0000 - (local_30._4_4_ & 0x7fffffff) <
          (uint)((uint)-(int)local_30 < (uint)((uint)-iStack_34 < (uint)(local_38 == 0)))) {
        if ((local_38 == 0 && (int)local_30 == 0) &&
            (iStack_34 == 0 && (local_30 & 0x7fffffff00000000) == 0)) {
          piVar2 = (int *)(DAT_00044024 + 0x43f14);
          uVar6 = *(uint *)(DAT_00044024 + 0x43f18);
        }
        else {
          piVar2 = (int *)(DAT_0004402c + 0x43ef8);
          if ((longlong)local_30 < 0) {
            piVar2 = (int *)(DAT_00044028 + 0x43ef4);
          }
          uVar6 = piVar2[1];
        }
      }
      else {
        piVar2 = (int *)(DAT_00044020 + 0x43eb8);
        uVar6 = *(uint *)(DAT_00044020 + 0x43ebc);
      }
      if (((uVar6 & 1) != 0) && (0 < *piVar2)) {
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
        add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
      }
      add_f128((f128)in_q0,(f128)in_q1);
      *piVar1 = local_38;
      piVar1[1] = iStack_34;
      piVar1[2] = (int)local_30;
      piVar1[3] = local_30._4_4_;
      return;
    }
  }
  *piVar1 = iVar4;
  piVar1[1] = iVar3;
  piVar1[2] = in_stack_00000000;
  piVar1[3] = in_stack_00000004;
  return;
}

