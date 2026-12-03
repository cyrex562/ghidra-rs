
void __negxf2(compiler_rt_f80__struct_2_Abi a)

{
  undefined4 *puVar1;
  ushort in_stack_00000000;
  
  puVar1 = (undefined4 *)a.mantissa;
  *puVar1 = a._8_4_;
  puVar1[1] = a._12_4_;
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  *(ushort *)(puVar1 + 2) = in_stack_00000000 ^ 0x8000;
  return;
}

