
compiler_rt_comparef_Order
__cmptf2(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  uint uVar4;
  compiler_rt_comparef_Order cVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  compiler_rt_comparef_Order *pcVar11;
  
  uVar9 = a.hi._4_4_;
  uVar8 = (uint)a.hi;
  uVar7 = a.lo._4_4_;
  uVar6 = (uint)a.lo;
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  uVar10 = uVar9 & 0x7fffffff;
  uVar1 = uVar7;
  if (uVar7 == 0) {
    uVar1 = uVar6;
  }
  bVar2 = 0x7fff0000 < uVar10;
  if ((uVar10 ^ 0x7fff0000) == 0) {
    bVar2 = uVar8 != 0;
  }
  if (uVar8 == 0 && (uVar10 ^ 0x7fff0000) == 0) {
    bVar2 = uVar1 != 0;
  }
  pcVar11 = &__anon_973094272;
  if (!bVar2) {
    uVar1 = b.hi._4_4_ & 0x7fffffff;
    uVar4 = b.lo._4_4_;
    if (b.lo._4_4_ == 0) {
      uVar4 = (uint)b.lo;
    }
    bVar2 = 0x7fff0000 < uVar1;
    if ((uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = (uint)b.hi != 0;
    }
    if ((uint)b.hi == 0 && (uVar1 ^ 0x7fff0000) == 0) {
      bVar2 = uVar4 != 0;
    }
    if (!bVar2) {
      if ((((uint)b.lo == 0 && uVar6 == 0) && ((uint)b.hi == 0 && uVar8 == 0)) &&
          ((b.lo._4_4_ == 0 && uVar7 == 0) && (uVar1 == 0 && uVar10 == 0))) {
        pcVar11 = &__anon_973094274;
      }
      else if ((int)(b.hi._4_4_ & uVar9) < 0) {
        uVar10 = uVar9 ^ b.hi._4_4_;
        bVar2 = b.lo._4_4_ < uVar7;
        if ((uVar7 ^ b.lo._4_4_) == 0) {
          bVar2 = (uint)b.lo < uVar6;
        }
        bVar3 = (int)b.hi._4_4_ < (int)uVar9;
        if (uVar10 == 0) {
          bVar3 = (uint)b.hi < uVar8;
        }
        if ((uVar8 ^ (uint)b.hi) == 0 && uVar10 == 0) {
          bVar3 = bVar2;
        }
        if (bVar3) {
          pcVar11 = &__anon_973094276;
        }
        else {
          pcVar11 = &__anon_973094277;
          if ((uVar6 == (uint)b.lo && (uVar8 ^ (uint)b.hi) == 0) &&
              ((uVar7 ^ b.lo._4_4_) == 0 && uVar10 == 0)) {
            pcVar11 = &__anon_973094274;
          }
        }
      }
      else {
        uVar10 = uVar9 ^ b.hi._4_4_;
        bVar2 = uVar7 < b.lo._4_4_;
        if ((uVar7 ^ b.lo._4_4_) == 0) {
          bVar2 = uVar6 < (uint)b.lo;
        }
        bVar3 = (int)uVar9 < (int)b.hi._4_4_;
        if (uVar10 == 0) {
          bVar3 = uVar8 < (uint)b.hi;
        }
        if ((uVar8 ^ (uint)b.hi) == 0 && uVar10 == 0) {
          bVar3 = bVar2;
        }
        if (bVar3) {
          pcVar11 = &__anon_973094276;
        }
        else {
          pcVar11 = &__anon_973094277;
          if ((uVar6 == (uint)b.lo && (uVar8 ^ (uint)b.hi) == 0) &&
              ((uVar7 ^ b.lo._4_4_) == 0 && uVar10 == 0)) {
            pcVar11 = &__anon_973094274;
          }
        }
      }
    }
  }
  cVar5 = *pcVar11;
  if ((pcVar11[1] & gt) == eq) {
    cVar5 = gt;
  }
  return cVar5;
}

