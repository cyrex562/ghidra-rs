
void __subxf3(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  undefined4 *puVar1;
  f80 in_q0;
  f80 in_q1;
  undefined4 local_20;
  undefined4 local_1c;
  undefined2 local_18;
  
  puVar1 = (undefined4 *)a.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg2(r2):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4] */
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u80 sign_bit_mask@[???] */
  add_f80(in_q0,in_q1);
  *puVar1 = local_20;
  puVar1[1] = local_1c;
  *(undefined2 *)(puVar1 + 2) = local_18;
  return;
}

