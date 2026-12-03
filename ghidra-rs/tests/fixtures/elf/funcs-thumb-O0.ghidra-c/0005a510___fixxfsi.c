
i32 __fixxfsi(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint local_28 [8];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: i32 result@[???] */
  uVar2 = 0;
  uVar3 = a._8_4_ & 0x7fff;
  if (0x3ffe < uVar3) {
    uVar2 = (uint)(short)a.exponent;
    if (uVar3 < 0x401e) {
      local_28[7] = 0;
      local_28[6] = 0;
      local_28[5] = 0;
      local_28[4] = 0;
      local_28[3] = 0;
      local_28[0] = (uint)a.mantissa;
      local_28[1] = a.mantissa._4_4_;
      local_28[2] = 0;
      uVar3 = (0x3e - uVar2 & 0x7f) >> 5;
      uVar1 = 0x3e - uVar2 & 0x1f;
      uVar3 = local_28[uVar3] >> uVar1 | (local_28[uVar3 + 1] << 1) << (uVar1 ^ 0x1f);
      if (0x7fffffff < uVar2) {
        uVar3 = -uVar3;
      }
      return uVar3;
    }
    uVar2 = (int)uVar2 >> 0xf ^ 0x7fffffff;
  }
  return uVar2;
}

