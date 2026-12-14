
void fminq(compiler_rt_f128__struct_0_Abi__struct_1 x,compiler_rt_f128__struct_0_Abi__struct_1 y)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  uint *puVar6;
  uint uVar7;
  uint *puVar8;
  uint *puVar9;
  uint in_stack_00000020;
  uint in_stack_00000024;
  uint local_28;
  uint local_24;
  uint local_20;
  uint local_1c;
  uint local_18;
  uint local_14;
  
  local_24 = x.hi._4_4_;
  local_28 = (uint)x.hi;
  puVar8 = (uint *)x.lo;
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
                    /* Unresolved local var: compiler_rt.f128__struct_0.Repr repr@[???] */
  uVar5 = y.lo._4_4_ & 0x7fffffff;
  local_1c = y.lo._4_4_;
  local_20 = (uint)y.lo;
  uVar7 = local_24;
  if (local_24 == 0) {
    uVar7 = local_28;
  }
  bVar2 = 0x7fff0000 < uVar5;
  if ((uVar5 ^ 0x7fff0000) == 0) {
    bVar2 = (uint)y.lo != 0;
  }
  if ((uint)y.lo == 0 && (uVar5 ^ 0x7fff0000) == 0) {
    bVar2 = uVar7 != 0;
  }
  local_14 = y.hi._4_4_;
  local_18 = (uint)y.hi;
  if (bVar2) {
    puVar6 = &local_18;
  }
  else {
    uVar1 = in_stack_00000024 & 0x7fffffff;
    uVar4 = y.hi._4_4_;
    if (y.hi._4_4_ == 0) {
      uVar4 = (uint)y.hi;
    }
    bVar2 = 0x7fff0000 < uVar1;
    if ((uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = in_stack_00000020 != 0;
    }
    if (in_stack_00000020 == 0 && (uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = uVar4 != 0;
    }
    if (bVar2) {
      puVar6 = &local_28;
    }
    else if ((int)(in_stack_00000024 ^ y.lo._4_4_) < 0) {
      puVar6 = &local_18;
      if ((int)y.lo._4_4_ < 0) {
        puVar6 = &local_28;
      }
    }
    else {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???] */
      bVar2 = 0x7fff0000 < uVar5;
      if ((uVar5 ^ 0x7fff0000) == 0) {
        bVar2 = (uint)y.lo != 0;
      }
      if ((uint)y.lo == 0 && (uVar5 ^ 0x7fff0000) == 0) {
        bVar2 = uVar7 != 0;
      }
      puVar9 = &__anon_973094272;
      if (!bVar2) {
        bVar2 = 0x7fff0000 < uVar1;
        if ((uVar1 ^ 0x7fff0000) == 0) {
          bVar2 = in_stack_00000020 != 0;
        }
        if (in_stack_00000020 == 0 && (uVar1 ^ 0x7fff0000) == 0) {
          bVar2 = uVar4 != 0;
        }
        if (!bVar2) {
          if ((((uint)y.hi == 0 && local_28 == 0) && (in_stack_00000020 == 0 && (uint)y.lo == 0)) &&
              ((y.hi._4_4_ == 0 && local_24 == 0) && (uVar1 == 0 && uVar5 == 0))) {
            puVar9 = &__anon_973094274;
          }
          else if ((int)(in_stack_00000024 & y.lo._4_4_) < 0) {
            uVar5 = y.lo._4_4_ ^ in_stack_00000024;
            bVar2 = y.hi._4_4_ < local_24;
            if ((local_24 ^ y.hi._4_4_) == 0) {
              bVar2 = (uint)y.hi < local_28;
            }
            bVar3 = (int)in_stack_00000024 < (int)y.lo._4_4_;
            if (uVar5 == 0) {
              bVar3 = in_stack_00000020 < (uint)y.lo;
            }
            if (((uint)y.lo ^ in_stack_00000020) == 0 && uVar5 == 0) {
              bVar3 = bVar2;
            }
            if (bVar3) {
              puVar9 = &__anon_973094276;
            }
            else {
              puVar9 = &__anon_973094277;
              if ((local_28 == (uint)y.hi && ((uint)y.lo ^ in_stack_00000020) == 0) &&
                  ((local_24 ^ y.hi._4_4_) == 0 && uVar5 == 0)) {
                puVar9 = &__anon_973094274;
              }
            }
          }
          else {
            uVar5 = y.lo._4_4_ ^ in_stack_00000024;
            bVar2 = local_24 < y.hi._4_4_;
            if ((local_24 ^ y.hi._4_4_) == 0) {
              bVar2 = local_28 < (uint)y.hi;
            }
            bVar3 = (int)y.lo._4_4_ < (int)in_stack_00000024;
            if (uVar5 == 0) {
              bVar3 = (uint)y.lo < in_stack_00000020;
            }
            if (((uint)y.lo ^ in_stack_00000020) == 0 && uVar5 == 0) {
              bVar3 = bVar2;
            }
            if (bVar3) {
              puVar9 = &__anon_973094276;
            }
            else {
              puVar9 = &__anon_973094277;
              if ((local_28 == (uint)y.hi && ((uint)y.lo ^ in_stack_00000020) == 0) &&
                  ((local_24 ^ y.hi._4_4_) == 0 && uVar5 == 0)) {
                puVar9 = &__anon_973094274;
              }
            }
          }
        }
      }
      puVar6 = &local_18;
      if ((~puVar9[1] & 1 | *puVar9 & 0x80000000) == 0x80000000) {
        puVar6 = &local_28;
      }
    }
  }
  uVar5 = *puVar6;
  puVar8[2] = puVar6[2];
  uVar7 = puVar6[1];
  puVar8[3] = puVar6[3];
  *puVar8 = uVar5;
  puVar8[1] = uVar7;
  return;
}

