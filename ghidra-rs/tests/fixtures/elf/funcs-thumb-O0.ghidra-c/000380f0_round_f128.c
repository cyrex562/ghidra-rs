
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

void round_f128(void)

{
  bool bVar1;
  int *in_r0;
  uint uVar2;
  ulonglong *puVar3;
  int in_r2;
  int in_r3;
  undefined8 *puVar4;
  int *piVar5;
  undefined1 in_q0 [16];
  undefined1 in_q1 [16];
  int in_stack_00000000;
  uint in_stack_00000004;
  undefined8 local_48;
  ulonglong local_40;
  undefined8 local_38;
  undefined8 uStack_30;
  
                    /* Unresolved local var: f128 x@[???]
                       Unresolved local var: f128 y@[???]
                       Unresolved local var: u128 e@[???] */
  uVar2 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
  if (0x406e < uVar2) goto LAB_00038444;
  if (0x3ffd < uVar2) {
    local_48 = DAT_00038460;
    local_40 = DAT_00038468;
    add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_48 = DAT_00038470;
    local_40 = DAT_00038478;
    add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
    local_40 = CONCAT44(in_stack_00000004,in_stack_00000000) | 0x8000000000000000;
    add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
    if ((uStack_30._4_4_ & 0x7fffffff) < 0x7fff0000 ||
        0x7fff0000 - (uStack_30._4_4_ & 0x7fffffff) <
        (uint)((uint)-(int)uStack_30 < (uint)((uint)-local_38._4_4_ < (uint)((int)local_38 == 0))))
    {
      bVar1 = (uint)((uint)-local_38._4_4_ < (uint)((int)local_38 == 0)) <= (uint)-(int)uStack_30;
      if ((int)(0x3ffe0000 - (uStack_30._4_4_ + bVar1)) < 0 ==
          (SBORROW4(0x3ffe0000,uStack_30._4_4_) !=
          SBORROW4(0x3ffe0000 - uStack_30._4_4_,(uint)bVar1))) {
        if ((longlong)uStack_30 < 0) {
          bVar1 = (uint)((uint)-local_38._4_4_ < (uint)((int)local_38 == 0)) <=
                  (uint)-(int)uStack_30;
          if ((int)(-0x40020000 - (uStack_30._4_4_ + bVar1)) < 0 ==
              (SBORROW4(-0x40020000,uStack_30._4_4_) !=
              SBORROW4(-0x40020000 - uStack_30._4_4_,(uint)bVar1))) {
            piVar5 = (int *)(DAT_000384b4 + 0x38388);
            if (((int)local_38 == 0 && (int)uStack_30 == 0) &&
                (local_38._4_4_ == 0 && uStack_30._4_4_ == 0xbffe0000)) {
              piVar5 = (int *)(DAT_000384b8 + 0x3838c);
            }
          }
          else {
            piVar5 = (int *)(DAT_000384b0 + 0x38368);
          }
        }
        else {
          piVar5 = (int *)(DAT_000384ac + 0x38344);
          if ((int)uStack_30._4_4_ < -0x40020000) {
            piVar5 = (int *)(DAT_000384a8 + 0x38340);
          }
        }
        goto LAB_0003838c;
      }
      local_40 = CONCAT44(in_stack_00000004,in_stack_00000000) & 0x7fffffffffffffff;
      add_f128((f128)in_q0,(f128)in_q1);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 sign_bit_mask@[???] */
      local_48 = DAT_00038480;
      local_40 = DAT_00038488;
    }
    else {
      piVar5 = (int *)(DAT_000384a4 + 0x38264);
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???]
                       Unresolved local var: u128 bAbs@[???] */
LAB_0003838c:
      if (((piVar5[1] & 1U) == 0) || (0 < *piVar5)) {
        local_40 = CONCAT44(in_stack_00000004,in_stack_00000000) & 0x7fffffffffffffff;
        local_48 = CONCAT44(in_r3,in_r2);
      }
      else {
        local_40 = CONCAT44(in_stack_00000004,in_stack_00000000) & 0x7fffffffffffffff;
        add_f128((f128)in_q0,(f128)in_q1);
        local_48 = DAT_00038490;
        local_40 = DAT_00038498;
      }
    }
    add_f128((f128)in_q0,(f128)in_q1);
    in_stack_00000000 = (int)uStack_30;
    in_r3 = (int)((ulonglong)local_38 >> 0x20);
    in_r2 = (int)local_38;
    in_stack_00000004 = (uint)(uStack_30 >> 0x20) ^ in_stack_00000004 & 0x80000000;
    goto LAB_00038444;
  }
  puVar4 = &local_38;
  local_48 = DAT_00038460;
  local_40 = DAT_00038468;
  add_f128((f128)in_q0,(f128)in_q1);
  uVar2 = in_stack_00000004 & 0x7fffffff;
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 integerBit@[???]
                       Unresolved local var: u128 quietBit@[???]
                       Unresolved local var: u128 significandMask@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 qnanRep@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 minNormalRep@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u128 aSignificand@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u128 aAbs@[???] */
  if (uVar2 < 0x7fff0000 ||
      0x7fff0000 - uVar2 <
      (uint)((uint)-in_stack_00000000 < (uint)((uint)-in_r3 < (uint)(in_r2 == 0)))) {
    if ((in_r2 != 0 || in_stack_00000000 != 0) || (in_r3 != 0 || uVar2 != 0x7fff0000)) {
      puVar3 = &uStack_30;
      uVar2 = in_stack_00000004 & 0x80000000;
      in_r2 = 0;
      in_r3 = 0;
      in_stack_00000000 = 0;
      goto LAB_00038310;
    }
    in_r2 = 0;
    in_r3 = 0;
    puVar4 = (undefined8 *)(DAT_000384a0 + 0x3828c);
  }
  else {
    puVar3 = &local_40;
    uVar2 = in_stack_00000004 | 0x8000;
    puVar4 = &local_48;
LAB_00038310:
    *(int *)puVar3 = in_stack_00000000;
    *(uint *)((int)puVar3 + 4) = uVar2;
  }
  in_stack_00000000 = *(int *)(puVar4 + 1);
  in_stack_00000004 = *(uint *)((int)puVar4 + 0xc);
LAB_00038444:
  *in_r0 = in_r2;
  in_r0[1] = in_r3;
  in_r0[2] = in_stack_00000000;
  in_r0[3] = in_stack_00000004;
  return;
}

