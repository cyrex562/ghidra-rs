
u32 __fixunsxfsi(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  u32 uVar3;
  uint local_28 [8];
  
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
  uVar3 = 0;
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 result@[???] */
  if (((-1 < (short)a.exponent) && (uVar2 = a._8_4_ & 0x7fff, 0x3ffe < uVar2)) &&
     (uVar3 = 0xffffffff, uVar2 < 0x401f)) {
    local_28[0] = (uint)a.mantissa;
    local_28[1] = a.mantissa._4_4_;
    local_28[2] = 0;
    uVar2 = 0x3e - (int)(short)a.exponent;
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    local_28[3] = 0;
    uVar1 = (uVar2 & 0x7f) >> 5;
    uVar2 = uVar2 & 0x1f;
    uVar3 = local_28[uVar1] >> uVar2 | (local_28[uVar1 + 1] << 1) << (uVar2 ^ 0x1f);
  }
  return uVar3;
}

