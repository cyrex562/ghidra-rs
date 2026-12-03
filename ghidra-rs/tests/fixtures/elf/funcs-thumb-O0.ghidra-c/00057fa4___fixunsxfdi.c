
u64 __fixunsxfdi(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint local_30 [8];
  
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[DW_OP_breg0(r0):
                       0; DW_OP_lit1; DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_lit1; DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus;
                       DW_OP_and; DW_OP_stack_value; DW_OP_piece: 4; DW_OP_breg1(r1): 0; DW_OP_lit1;
                       DW_OP_constu: 64; DW_OP_shl; DW_OP_lit1; DW_OP_minus; DW_OP_and; DW_OP_lit1;
                       DW_OP_constu: 80; DW_OP_shl; DW_OP_lit1; DW_OP_minus; DW_OP_and;
                       DW_OP_stack_value; DW_OP_piece: 4] */
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u64 result@[???] */
  if ((short)a.exponent < 0) {
    return 0;
  }
  uVar3 = a._8_4_ & 0x7fff;
  uVar4 = 0;
  uVar1 = 0;
  if (0x3ffe < uVar3) {
    uVar4 = 0xffffffff;
    uVar1 = 0xffffffff;
    if (uVar3 - 0x3fff < 0x40) {
      if (uVar3 - 0x3fff == 0x3f) {
        uVar4 = a.mantissa._4_4_;
        uVar1 = (uint)a.mantissa;
      }
      else {
        local_30[0] = (uint)a.mantissa;
        local_30[1] = a.mantissa._4_4_;
        local_30[2] = 0;
        local_30[7] = 0;
        local_30[6] = 0;
        local_30[5] = 0;
        local_30[4] = 0;
        local_30[3] = 0;
        uVar2 = (0x3e - uVar3 & 0x7f) >> 5;
        uVar1 = 0x3e - uVar3 & 0x1f;
        uVar4 = local_30[uVar2 + 1] >> uVar1 | (local_30[uVar2 + 2] << 1) << (uVar1 ^ 0x1f);
        uVar1 = local_30[uVar2] >> uVar1 | (local_30[uVar2 + 1] << 1) << (uVar1 ^ 0x1f);
      }
    }
  }
  return CONCAT44(uVar4,uVar1);
}

