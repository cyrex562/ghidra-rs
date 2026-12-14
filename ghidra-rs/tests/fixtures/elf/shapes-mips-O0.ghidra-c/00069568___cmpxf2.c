
compiler_rt_comparef_Order __cmpxf2(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  bool bVar1;
  bool bVar2;
  compiler_rt_comparef_Order cVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  ushort uVar7;
  uint uVar8;
  
  uVar6 = a.mantissa._4_4_;
  uVar5 = (uint)a.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar4 = (uint)(short)b.exponent;
  cVar3 = gt;
                    /* Unresolved local var: math.F80 b_rep@[???] */
  if ((((a._8_4_ & 0x7fff) != 0x7fff) || (uVar5 == 0 && uVar6 == 0x80000000)) &&
     (((uVar4 & 0x7fff) != 0x7fff || ((uint)b.mantissa == 0 && b.mantissa._4_4_ == 0x80000000)))) {
    uVar7 = a.exponent;
    uVar8 = (uint)(short)uVar7;
    cVar3 = eq;
    if ((((uVar5 != 0 || ((b.exponent | uVar7) & 0x7fff) != 0) || (uint)b.mantissa != 0) ||
         (uVar6 != 0 || b.mantissa._4_4_ != 0)) &&
       ((uVar5 != (uint)b.mantissa || (uVar6 ^ b.mantissa._4_4_) != 0 || (uVar8 != uVar4)))) {
      if ((uVar8 & 0xffff8000) == (uVar4 & 0xffff8000)) {
        bVar1 = uVar6 < b.mantissa._4_4_;
        if ((uVar6 ^ b.mantissa._4_4_) == 0) {
          bVar1 = uVar5 < (uint)b.mantissa;
        }
        bVar2 = uVar7 < b.exponent;
        if (uVar7 == b.exponent) {
          bVar2 = bVar1;
        }
        cVar3 = gt;
        if (((uVar8 & 0x8000) != 0) != bVar2) {
          cVar3 = lt;
        }
      }
      else {
        cVar3 = gt;
        if ((int)uVar8 < (int)uVar4) {
          cVar3 = lt;
        }
      }
    }
  }
  return cVar3;
}

