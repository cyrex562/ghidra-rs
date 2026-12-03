
c_long __unordxf2(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  uint uVar1;
  uint uVar2;
  
                    /* Unresolved local var: u80 bAbs@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 infRep@[???] */
  uVar1 = a._8_4_ & 0x7fff;
  uVar2 = b.exponent & 0x7fff;
  return (uint)(0x7ffe < uVar1 &&
                (uint)(a.mantissa._4_4_ < 0x80000000 ||
                      0x80000000 - a.mantissa._4_4_ < (uint)((int)a.mantissa == 0)) <=
                0x7fff - uVar1 ||
               0x7ffe < uVar2 &&
               (uint)(b.mantissa._4_4_ < 0x80000000 ||
                     0x80000000 - b.mantissa._4_4_ < (uint)((int)b.mantissa == 0)) <= 0x7fff - uVar2
               );
}

