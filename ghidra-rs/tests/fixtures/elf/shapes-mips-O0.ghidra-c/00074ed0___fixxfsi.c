
i32 __fixxfsi(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  u16 uVar3;
  uint local_28 [8];
  
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 result@[???] */
  uVar2 = a._8_4_ & 0x7fff;
  uVar1 = 0;
  if (0x3ffe < uVar2) {
    uVar3 = a.exponent;
    if (uVar2 < 0x401e) {
      local_28[0] = (uint)a.mantissa;
      local_28[1] = a.mantissa._4_4_;
      local_28[7] = 0;
      local_28[6] = 0;
      local_28[5] = 0;
      local_28[4] = 0;
      local_28[3] = 0;
      local_28[2] = 0;
      uVar1 = 0x3e - (int)(short)uVar3;
      uVar2 = uVar1 >> 3 & 0xc;
      uVar2 = *(uint *)((int)local_28 + uVar2) >> (uVar1 & 0x1f) |
              (*(int *)((int)local_28 + uVar2 + 4) << 1) << (uVar1 & 0x1f ^ 0x1f);
      uVar1 = -uVar2;
      if (-1 < (short)uVar3) {
        uVar1 = uVar2;
      }
    }
    else {
      uVar1 = (int)(short)uVar3 >> 0xf ^ 0x7fffffff;
    }
  }
  return uVar1;
}

