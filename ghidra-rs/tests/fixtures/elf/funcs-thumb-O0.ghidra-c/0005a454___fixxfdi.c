
i64 __fixxfdi(compiler_rt_f80__struct_2_Abi a)

{
  u16 uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint local_30 [8];
  
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i64 result@[???] */
  local_30[0] = (uint)a.mantissa;
  uVar4 = a._8_4_ & 0x7fff;
  if (uVar4 < 0x3fff) {
    return 0;
  }
  uVar1 = a.exponent;
  if (0x403d < uVar4) {
    local_30[0] = 0x7fffffff;
  }
  uVar5 = (int)(short)uVar1 >> 0xf;
  if (0x403d < uVar4) {
    return CONCAT44(local_30[0] ^ uVar5,~uVar5);
  }
  uVar5 = 0x3e - (int)(short)uVar1;
  local_30[7] = 0;
  local_30[6] = 0;
  local_30[5] = 0;
  local_30[4] = 0;
  local_30[3] = 0;
  local_30[1] = a.mantissa._4_4_;
  local_30[2] = 0;
  uVar4 = (uVar5 & 0x7f) >> 5;
  uVar5 = uVar5 & 0x1f;
  uVar3 = local_30[uVar4 + 1] >> uVar5 | (local_30[uVar4 + 2] << 1) << (uVar5 ^ 0x1f);
  uVar2 = local_30[uVar4] >> uVar5 | (local_30[uVar4 + 1] << 1) << (uVar5 ^ 0x1f);
  uVar5 = -(uVar3 + (uVar2 != 0));
  uVar4 = -uVar2;
  if ((uint)(int)(short)uVar1 < 0x80000000) {
    uVar5 = uVar3;
    uVar4 = uVar2;
  }
  return CONCAT44(uVar5,uVar4);
}

