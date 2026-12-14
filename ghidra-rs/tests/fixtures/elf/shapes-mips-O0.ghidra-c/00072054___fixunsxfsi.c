
u32 __fixunsxfsi(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  uint local_28 [8];
  
  uVar1 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 result@[???] */
  if (((-1 < (short)a.exponent) && (uVar2 = a._8_4_ & 0x7fff, 0x3ffe < uVar2)) &&
     (uVar1 = 0xffffffff, uVar2 < 0x401f)) {
    local_28[0] = (uint)a.mantissa;
    local_28[1] = a.mantissa._4_4_;
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    local_28[3] = 0;
    local_28[2] = 0;
    uVar1 = 0x3e - (int)(short)a.exponent;
    uVar2 = uVar1 >> 3 & 0xc;
    uVar1 = *(uint *)((int)local_28 + uVar2) >> (uVar1 & 0x1f) |
            (*(int *)((int)local_28 + uVar2 + 4) << 1) << (uVar1 & 0x1f ^ 0x1f);
  }
  return uVar1;
}

