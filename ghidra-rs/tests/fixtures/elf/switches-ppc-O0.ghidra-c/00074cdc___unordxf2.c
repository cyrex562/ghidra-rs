
c_long __unordxf2(compiler_rt_f80__struct_2_Abi *a,compiler_rt_f80__struct_2_Abi *b)

{
  bool bVar1;
  bool bVar2;
  undefined4 in_register_00000020;
  ulonglong in_r5;
  uint in_stack_00000010;
  int in_stack_00000014;
  ushort in_stack_0000001a;
  
                    /* Unresolved local var: u80 aAbs@[???]
                       Unresolved local var: u80 bAbs@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 infRep@[???] */
  bVar2 = 0x7fff < (in_r5 & 0x7fff);
  bVar1 = (compiler_rt_f80__struct_2_Abi *)0x80000000 < a;
  if (a == (compiler_rt_f80__struct_2_Abi *)0x80000000) {
    bVar1 = CONCAT44(in_register_00000020,b) != 0;
  }
  if ((~in_r5 & 0x7fff) == 0) {
    bVar2 = bVar1;
  }
  bVar1 = 0x80000000 < in_stack_00000010;
  if (in_stack_00000010 == 0x80000000) {
    bVar1 = in_stack_00000014 != 0;
  }
  if ((in_stack_0000001a & 0x7fff) == 0x7fff) {
    return (c_long)(byte)(bVar2 | bVar1);
  }
  return (c_long)(byte)(bVar2 | 0x7fff < (in_stack_0000001a & 0x7fff));
}

