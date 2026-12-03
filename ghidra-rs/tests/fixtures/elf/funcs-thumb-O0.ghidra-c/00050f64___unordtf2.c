
c_long __unordtf2(compiler_rt_f128__struct_0_Abi__struct_1 a,
                 compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  uint uVar1;
  
                    /* Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  uVar1 = a.hi._4_4_ & 0x7fffffff;
  return (uint)(0x7ffeffff < uVar1 &&
                (uint)((uint)-(int)a.hi < (uint)((uint)-a.lo._4_4_ < (uint)((int)a.lo == 0))) <=
                0x7fff0000 - uVar1 ||
               0x7ffeffff < (b.hi._4_4_ & 0x7fffffff) &&
               (uint)((uint)-(int)b.hi < (uint)((uint)-b.lo._4_4_ < (uint)((int)b.lo == 0))) <=
               0x7fff0000 - (b.hi._4_4_ & 0x7fffffff));
}

