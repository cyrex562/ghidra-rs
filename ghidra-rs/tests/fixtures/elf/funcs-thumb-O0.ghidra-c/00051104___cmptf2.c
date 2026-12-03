
compiler_rt_comparef_Order
__cmptf2(compiler_rt_f128__struct_0_Abi__struct_1 a,compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  bool bVar1;
  uint uVar2;
  compiler_rt_comparef_Order cVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  compiler_rt_comparef_Order *pcVar9;
  
  uVar6 = a.hi._4_4_;
  uVar5 = (uint)a.hi;
  uVar4 = a.lo._4_4_;
  uVar2 = (uint)a.lo;
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  pcVar9 = (compiler_rt_comparef_Order *)(DAT_00051230 + 0x51124);
  uVar8 = uVar6 & 0x7fffffff;
  if (uVar8 < 0x7fff0000 ||
      0x7fff0000 - uVar8 < (uint)(-uVar5 < (uint)(-uVar4 < (uint)(uVar2 == 0)))) {
    uVar7 = b.hi._4_4_ & 0x7fffffff;
    if (uVar7 < 0x7fff0000 ||
        0x7fff0000 - uVar7 < (uint)(-(uint)b.hi < (uint)(-b.lo._4_4_ < (uint)((uint)b.lo == 0)))) {
      if ((((uint)b.lo == 0 && uVar2 == 0) && ((uint)b.hi == 0 && uVar5 == 0)) &&
          ((b.lo._4_4_ == 0 && uVar4 == 0) && (uVar7 == 0 && uVar8 == 0))) {
        cVar3 = *(compiler_rt_comparef_Order *)(DAT_00051234 + 0x511b8);
        if ((*(uint *)(DAT_00051234 + 0x511bc) & 1) == 0) {
          cVar3 = gt;
        }
        return cVar3;
      }
      if ((int)(b.hi._4_4_ & uVar6) < 0) {
        bVar1 = (uint)(uVar4 < b.lo._4_4_ || b.lo._4_4_ - uVar4 < (uint)(uVar2 <= (uint)b.lo)) <=
                (uint)b.hi - uVar5;
        if ((int)(b.hi._4_4_ - (uVar6 + ((uint)b.hi <= uVar5 && bVar1))) < 0 !=
            (SBORROW4(b.hi._4_4_,uVar6) !=
            SBORROW4(b.hi._4_4_ - uVar6,(uint)((uint)b.hi <= uVar5 && bVar1)))) {
          cVar3 = *(compiler_rt_comparef_Order *)(DAT_0005123c + 0x511e4);
          if ((*(uint *)(DAT_0005123c + 0x511e8) & 1) == 0) {
            cVar3 = gt;
          }
          return cVar3;
        }
      }
      else {
        bVar1 = (uint)(b.lo._4_4_ < uVar4 || uVar4 - b.lo._4_4_ < (uint)((uint)b.lo <= uVar2)) <=
                uVar5 - (uint)b.hi;
        if ((int)(uVar6 - (b.hi._4_4_ + (uVar5 <= (uint)b.hi && bVar1))) < 0 !=
            (SBORROW4(uVar6,b.hi._4_4_) !=
            SBORROW4(uVar6 - b.hi._4_4_,(uint)(uVar5 <= (uint)b.hi && bVar1)))) {
          pcVar9 = (compiler_rt_comparef_Order *)(DAT_00051238 + 0x511a0);
          goto LAB_0005119c;
        }
      }
      pcVar9 = (compiler_rt_comparef_Order *)(DAT_00051244 + 0x5121c);
      if ((uVar2 == (uint)b.lo && uVar5 == (uint)b.hi) &&
          (uVar4 == b.lo._4_4_ && uVar6 == b.hi._4_4_)) {
        pcVar9 = (compiler_rt_comparef_Order *)(DAT_00051240 + 0x51214);
      }
      cVar3 = *pcVar9;
      if ((pcVar9[1] & gt) == eq) {
        cVar3 = gt;
      }
      return cVar3;
    }
  }
LAB_0005119c:
  cVar3 = *pcVar9;
  if ((pcVar9[1] & gt) == eq) {
    cVar3 = gt;
  }
  return cVar3;
}

