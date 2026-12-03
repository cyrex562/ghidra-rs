
void fmaxq(compiler_rt_f128__struct_0_Abi__struct_1 x,compiler_rt_f128__struct_0_Abi__struct_1 y)

{
  bool bVar1;
  u64 *puVar2;
  uint *puVar3;
  u64 *puVar4;
  uint uVar5;
  uint uVar6;
  u64 uVar7;
  uint in_stack_00000010;
  uint in_stack_00000014;
  uint local_48;
  uint uStack_44;
  uint uStack_40;
  uint local_3c;
  uint local_38;
  uint uStack_34;
  
  uStack_44 = x.hi._4_4_;
  local_48 = (uint)x.hi;
  puVar2 = (u64 *)x.lo;
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  uStack_40 = (uint)y.lo;
  uVar6 = y.lo._4_4_ & 0x7fffffff;
  local_3c = y.lo._4_4_;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  uStack_34 = y.hi._4_4_;
  local_38 = (uint)y.hi;
  if (0x7ffeffff < uVar6 &&
      (uint)(-(uint)y.lo < (uint)(-uStack_44 < (uint)(local_48 == 0))) <= 0x7fff0000 - uVar6) {
    *puVar2 = y.hi;
    puVar2[1] = CONCAT44(in_stack_00000014,in_stack_00000010);
    return;
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  if (0x7ffeffff < (in_stack_00000014 & 0x7fffffff) &&
      (uint)(-in_stack_00000010 < (uint)(-y.hi._4_4_ < (uint)((uint)y.hi == 0))) <=
      0x7fff0000 - (in_stack_00000014 & 0x7fffffff)) {
    puVar4 = (u64 *)&local_48;
    goto LAB_000411d4;
  }
  if ((int)(in_stack_00000014 ^ y.lo._4_4_) < 0) {
    puVar4 = (u64 *)&local_48;
    if ((int)y.lo._4_4_ < 0) {
      puVar4 = (u64 *)&local_38;
    }
    goto LAB_000411d4;
  }
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
  puVar3 = (uint *)(DAT_000411e8 + 0x410bc);
  if ((uVar6 < 0x7fff0000 ||
       0x7fff0000 - uVar6 < (uint)(-(uint)y.lo < (uint)(-uStack_44 < (uint)(local_48 == 0)))) &&
     (uVar5 = in_stack_00000014 & 0x7fffffff,
     uVar5 < 0x7fff0000 ||
     0x7fff0000 - uVar5 < (uint)(-in_stack_00000010 < (uint)(-y.hi._4_4_ < (uint)((uint)y.hi == 0)))
     )) {
    if ((((uint)y.hi == 0 && local_48 == 0) && (in_stack_00000010 == 0 && (uint)y.lo == 0)) &&
        ((y.hi._4_4_ == 0 && uStack_44 == 0) && (uVar5 == 0 && uVar6 == 0))) {
      puVar3 = (uint *)(DAT_000411ec + 0x4115c);
    }
    else if ((int)(in_stack_00000014 & y.lo._4_4_) < 0) {
      bVar1 = (uint)(uStack_44 < y.hi._4_4_ ||
                    y.hi._4_4_ - uStack_44 < (uint)(local_48 <= (uint)y.hi)) <=
              in_stack_00000010 - (uint)y.lo;
      if ((int)(in_stack_00000014 - (y.lo._4_4_ + (in_stack_00000010 <= (uint)y.lo && bVar1))) < 0
          == (SBORROW4(in_stack_00000014,y.lo._4_4_) !=
             SBORROW4(in_stack_00000014 - y.lo._4_4_,
                      (uint)(in_stack_00000010 <= (uint)y.lo && bVar1)))) goto LAB_00041180;
      puVar3 = (uint *)(DAT_000411f4 + 0x41180);
    }
    else {
      bVar1 = (uint)(y.hi._4_4_ < uStack_44 ||
                    uStack_44 - y.hi._4_4_ < (uint)((uint)y.hi <= local_48)) <=
              (uint)y.lo - in_stack_00000010;
      if ((int)(y.lo._4_4_ - (in_stack_00000014 + ((uint)y.lo <= in_stack_00000010 && bVar1))) < 0
          == (SBORROW4(y.lo._4_4_,in_stack_00000014) !=
             SBORROW4(y.lo._4_4_ - in_stack_00000014,
                      (uint)((uint)y.lo <= in_stack_00000010 && bVar1)))) {
LAB_00041180:
        puVar3 = (uint *)(DAT_000411fc + 0x411ac);
        if ((local_48 == (uint)y.hi && (uint)y.lo == in_stack_00000010) &&
            (uStack_44 == y.hi._4_4_ && y.lo._4_4_ == in_stack_00000014)) {
          puVar3 = (uint *)(DAT_000411f8 + 0x411a4);
        }
      }
      else {
        puVar3 = (uint *)(DAT_000411f0 + 0x4113c);
      }
    }
  }
  puVar4 = (u64 *)&local_38;
  if ((~*puVar3 & 0x80000000) != 0 || (~puVar3[1] & 1) != 0) {
    puVar4 = (u64 *)&local_48;
  }
LAB_000411d4:
  uVar7 = puVar4[1];
  *puVar2 = *puVar4;
  puVar2[1] = uVar7;
  return;
}

