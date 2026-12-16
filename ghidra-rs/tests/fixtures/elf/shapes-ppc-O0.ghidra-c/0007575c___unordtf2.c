
c_long __unordtf2(compiler_rt_f128__struct_0_Abi__struct_1 *a,
                 compiler_rt_f128__struct_0_Abi__struct_1 *b)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  uint uVar4;
  ulonglong in_r5;
  ulonglong in_r6;
  ulonglong in_r7;
  ulonglong uVar5;
  longlong in_r8;
  undefined4 in_register_00000048;
  int in__r9;
  longlong in_r10;
  
                    /* Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???] */
  if ((in_r5 & 0xffffffff) != 0) {
    in_r6 = in_r5;
  }
  uVar4 = (uint)a & 0x7fffffff ^ 0x7fff0000;
  bVar1 = b != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0;
  if (uVar4 != 0) {
    bVar1 = 0x7fff0000 < ((uint)a & 0x7fffffff);
  }
  bVar2 = in_r6 != 0;
  if (b != (compiler_rt_f128__struct_0_Abi__struct_1 *)0x0 || uVar4 != 0) {
    bVar2 = bVar1;
  }
  if (in__r9 != 0) {
    in_r10 = CONCAT44(in_register_00000048,in__r9);
  }
  uVar5 = in_r7 & 0x7fffffff ^ 0x7fff0000;
  bVar1 = in_r8 != 0;
  if (uVar5 != 0) {
    bVar1 = 0x7fff0000 < (in_r7 & 0x7fffffff);
  }
  bVar3 = in_r10 != 0;
  if (in_r8 != 0 || uVar5 != 0) {
    bVar3 = bVar1;
  }
  return (c_long)(byte)(bVar2 | bVar3);
}

