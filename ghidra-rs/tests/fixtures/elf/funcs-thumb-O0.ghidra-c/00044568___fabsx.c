
void __fabsx(compiler_rt_f80__struct_2_Abi a)

{
  undefined4 *puVar1;
  ushort in_stack_00000000;
  
  puVar1 = (undefined4 *)a.mantissa;
  *puVar1 = a._8_4_;
  puVar1[1] = a._12_4_;
                    /* Unresolved local var: u80 remove_sign@[???] */
  *(ushort *)(puVar1 + 2) = in_stack_00000000 & 0x7fff;
  return;
}

