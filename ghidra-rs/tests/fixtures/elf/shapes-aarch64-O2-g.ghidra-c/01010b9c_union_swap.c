
uint union_swap(uint v)

{
  uint uVar1;
  
                    /* Unresolved local var: word w@[DW_OP_breg0(x0): 0; DW_OP_lit24; DW_OP_shr;
                       DW_OP_stack_value; DW_OP_piece: 1; DW_OP_breg0(x0): 0; DW_OP_lit16;
                       DW_OP_shr; DW_OP_stack_value; DW_OP_piece: 1; DW_OP_breg0(x0): 0; DW_OP_lit8;
                       DW_OP_shr; DW_OP_stack_value; DW_OP_piece: 1; DW_OP_reg0(x0); DW_OP_piece: 1]
                       Unresolved local var: uchar t@[DW_OP_breg0(x0): 0; DW_OP_lit8; DW_OP_shr;
                       DW_OP_stack_value] */
  uVar1 = (v & 0xff00ff00) >> 8 | (v & 0xff00ff) << 8;
  return uVar1 >> 0x10 | uVar1 << 0x10;
}

