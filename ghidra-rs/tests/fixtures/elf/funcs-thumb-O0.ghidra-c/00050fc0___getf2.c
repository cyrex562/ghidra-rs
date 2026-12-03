
/* WARNING: Removing unreachable block (ram,0x000510a4) */
/* WARNING: Removing unreachable block (ram,0x00051078) */

compiler_rt_comparef_Order
__getf2(compiler_rt_f128__struct_0_Abi__struct_1 b,compiler_rt_f128__struct_0_Abi__struct_1 a)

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
  
  uVar6 = b.hi._4_4_;
  uVar5 = (uint)b.hi;
  uVar4 = b.lo._4_4_;
  uVar2 = (uint)b.lo;
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  pcVar9 = (compiler_rt_comparef_Order *)&__anon_1006648206;
  uVar8 = uVar6 & 0x7fffffff;
  if ((0x7ffeffff < uVar8 &&
       (uint)(-uVar5 < (uint)(-uVar4 < (uint)(uVar2 == 0))) <= 0x7fff0000 - uVar8) ||
     (uVar7 = a.hi._4_4_ & 0x7fffffff,
     0x7ffeffff < uVar7 &&
     (uint)(-(uint)a.hi < (uint)(-a.lo._4_4_ < (uint)((uint)a.lo == 0))) <= 0x7fff0000 - uVar7)) {
LAB_00051058:
    cVar3 = *pcVar9;
    if ((pcVar9[1] & gt) == eq) {
      cVar3 = lt;
    }
    return cVar3;
  }
  if ((((uint)a.lo == 0 && uVar2 == 0) && ((uint)a.hi == 0 && uVar5 == 0)) &&
      ((a.lo._4_4_ == 0 && uVar4 == 0) && (uVar7 == 0 && uVar8 == 0))) {
    return eq;
  }
  if ((int)(a.hi._4_4_ & uVar6) < 0) {
    bVar1 = (uint)(uVar4 < a.lo._4_4_ || a.lo._4_4_ - uVar4 < (uint)(uVar2 <= (uint)a.lo)) <=
            (uint)a.hi - uVar5;
    if ((int)(a.hi._4_4_ - (uVar6 + ((uint)a.hi <= uVar5 && bVar1))) < 0 !=
        (SBORROW4(a.hi._4_4_,uVar6) !=
        SBORROW4(a.hi._4_4_ - uVar6,(uint)((uint)a.hi <= uVar5 && bVar1)))) {
      return lt;
    }
  }
  else {
    bVar1 = (uint)(a.lo._4_4_ < uVar4 || uVar4 - a.lo._4_4_ < (uint)((uint)a.lo <= uVar2)) <=
            uVar5 - (uint)a.hi;
    if ((int)(uVar6 - (a.hi._4_4_ + (uVar5 <= (uint)a.hi && bVar1))) < 0 !=
        (SBORROW4(uVar6,a.hi._4_4_) !=
        SBORROW4(uVar6 - a.hi._4_4_,(uint)(uVar5 <= (uint)a.hi && bVar1)))) {
      pcVar9 = (compiler_rt_comparef_Order *)&__anon_1006648210;
      goto LAB_00051058;
    }
  }
  pcVar9 = (compiler_rt_comparef_Order *)&__anon_1006648211;
  if ((uVar2 == (uint)a.lo && uVar5 == (uint)a.hi) && (uVar4 == a.lo._4_4_ && uVar6 == a.hi._4_4_))
  {
    pcVar9 = (compiler_rt_comparef_Order *)&__anon_1006648208;
  }
  cVar3 = *pcVar9;
  if ((pcVar9[1] & gt) == eq) {
    cVar3 = lt;
  }
  return cVar3;
}

