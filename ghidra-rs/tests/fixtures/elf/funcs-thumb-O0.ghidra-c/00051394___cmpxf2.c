
compiler_rt_comparef_Order __cmpxf2(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  compiler_rt_comparef_Order cVar5;
  uint uVar6;
  bool bVar7;
  
  uVar3 = a._8_4_;
  uVar2 = a.mantissa._4_4_;
  uVar1 = (uint)a.mantissa;
  cVar5 = gt;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: math.F80 b_rep@[???]
                       Unresolved local var: math.F80 a_rep@[???] */
  if ((((~uVar3 & 0x7fff) != 0) || (uVar1 == 0 && uVar2 == 0x80000000)) &&
     ((uVar6 = (uint)b.exponent, (~uVar6 & 0x7fff) != 0 ||
      ((uint)b.mantissa == 0 && b.mantissa._4_4_ == 0x80000000)))) {
    uVar4 = uVar3 & 0xffff;
    cVar5 = eq;
    if (((uVar1 != 0 || ((uVar6 | uVar4) & 0x7fff) != 0) || (uint)b.mantissa != 0) ||
        (uVar2 != 0 || b.mantissa._4_4_ != 0)) {
      bVar7 = uVar1 == (uint)b.mantissa && uVar2 == b.mantissa._4_4_;
      if (uVar1 == (uint)b.mantissa && uVar2 == b.mantissa._4_4_) {
        bVar7 = uVar4 == uVar6;
      }
      if (!bVar7) {
        if ((uVar3 & 0x8000) == (b.exponent & 0x8000)) {
          cVar5 = gt;
          if (((uVar3 & 0x8000) != 0) !=
              (uVar4 <= uVar6 &&
              (uint)(b.mantissa._4_4_ < uVar2 ||
                    uVar2 - b.mantissa._4_4_ < (uint)((uint)b.mantissa <= uVar1)) <= uVar4 - uVar6))
          {
            cVar5 = lt;
          }
          return cVar5;
        }
        cVar5 = gt;
        if ((short)a.exponent < (short)b.exponent) {
          cVar5 = lt;
        }
        return cVar5;
      }
    }
  }
  return cVar5;
}

