
c_long __unordtf2(compiler_rt_f128__struct_0_Abi__struct_1 a,
                 compiler_rt_f128__struct_0_Abi__struct_1 b)

{
  uint uVar1;
  bool bVar2;
  bool bVar3;
  int iVar4;
  uint uVar5;
  
                    /* Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  if (b.lo._4_4_ == 0) {
    b.lo._4_4_ = (int)b.lo;
  }
  uVar5 = b.hi._4_4_ & 0x7fffffff ^ 0x7fff0000;
  bVar2 = 0x7fff0000 < (b.hi._4_4_ & 0x7fffffff);
  if (uVar5 == 0) {
    bVar2 = (int)b.hi != 0;
  }
  uVar1 = a.hi._4_4_ & 0x7fffffff;
  if ((int)b.hi == 0 && uVar5 == 0) {
    bVar2 = b.lo._4_4_ != 0;
  }
  uVar5 = uVar1 ^ 0x7fff0000;
  bVar3 = 0x7fff0000 < uVar1;
  if (uVar5 == 0) {
    bVar3 = (int)a.hi != 0;
  }
  iVar4 = a.lo._4_4_;
  if (a.lo._4_4_ == 0) {
    iVar4 = (int)a.lo;
  }
  if ((int)a.hi == 0 && uVar5 == 0) {
    bVar3 = iVar4 != 0;
  }
  return (uint)(byte)(bVar3 | bVar2);
}

