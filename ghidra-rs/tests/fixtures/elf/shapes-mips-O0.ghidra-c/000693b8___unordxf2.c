
c_long __unordxf2(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  uint uVar4;
  
                    /* Unresolved local var: u80 bAbs@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 infRep@[???] */
  bVar1 = 0x80000000 < a.mantissa._4_4_;
  if (a.mantissa._4_4_ == 0x80000000) {
    bVar1 = (int)a.mantissa != 0;
  }
  uVar4 = a._8_4_ & 0x7fff;
  bVar2 = 0x80000000 < b.mantissa._4_4_;
  if (b.mantissa._4_4_ == 0x80000000) {
    bVar2 = (int)b.mantissa != 0;
  }
  bVar3 = 0x7fff < uVar4;
  if (uVar4 == 0x7fff) {
    bVar3 = bVar1;
  }
  bVar1 = 0x7fff < (b.exponent & 0x7fff);
  if ((b.exponent & 0x7fff) == 0x7fff) {
    bVar1 = bVar2;
  }
  return (uint)(byte)(bVar3 | bVar1);
}

