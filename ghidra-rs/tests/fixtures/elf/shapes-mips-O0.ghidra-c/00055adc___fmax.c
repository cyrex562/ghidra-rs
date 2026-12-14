
void __fmax(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b,
           compiler_rt_f80__struct_2_Abi c)

{
  bool bVar1;
  bool bVar2;
  undefined1 auVar3 [16];
  undefined1 auVar4 [16];
  ushort uVar5;
  ushort uVar6;
  uint uVar7;
  uint *puVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  undefined1 x [16];
  ushort in_stack_00000030;
  undefined4 local_50;
  int local_4c;
  uint local_48;
  undefined4 local_44;
  undefined4 local_20;
  uint local_1c;
  uint local_18;
  uint local_14;
  
  uVar15 = a._12_4_;
  uVar12 = a._8_4_;
  puVar8 = (uint *)a.mantissa;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u128 abs_result@[???] */
  if ((((ushort)b.mantissa & 0x7fff) == 0) && (uVar12 == 0 && uVar15 == 0)) {
    local_4c = 0;
    local_48 = 0;
    local_44 = 0;
  }
  else if (((ushort)b.mantissa & 0x7fff) == 0x7fff) {
    local_4c = uVar12 << 0x11;
    local_44 = uVar15 >> 0xf | 0x7fff0000;
    local_48 = uVar12 >> 0xf | uVar15 << 0x11;
  }
  else if ((int)uVar15 < 0) {
    local_4c = uVar12 << 0x11;
    local_48 = uVar12 >> 0xf | uVar15 << 0x11;
    local_44 = (uint)((ushort)b.mantissa & 0x7fff) << 0x10 | (uVar15 & 0x7fff8000) >> 0xf;
  }
  else {
    local_4c = uVar12 << 0x11;
    local_44 = uVar15 >> 0xf;
    local_48 = uVar12 >> 0xf | uVar15 << 0x11;
  }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u128 abs_result@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u16 sign@[???] */
  local_44 = local_44 | (uint)((ushort)b.mantissa & 0x8000) << 0x10;
  local_50 = 0;
  if ((((ushort)c.mantissa & 0x7fff) == 0) && (b._8_4_ == 0 && b._12_4_ == 0)) {
    iVar14 = 0;
    uVar12 = 0;
    uVar15 = 0;
  }
  else if (((ushort)c.mantissa & 0x7fff) == 0x7fff) {
    uVar15 = (uint)b._12_4_ >> 0xf | 0x7fff0000;
    iVar14 = b._8_4_ << 0x11;
    uVar12 = (uint)b._8_4_ >> 0xf | b._12_4_ << 0x11;
  }
  else if ((int)b._12_4_ < 0) {
    iVar14 = b._8_4_ << 0x11;
    uVar12 = (uint)b._8_4_ >> 0xf | b._12_4_ << 0x11;
    uVar15 = (uint)((ushort)c.mantissa & 0x7fff) << 0x10 | (b._12_4_ & 0x7fff8000) >> 0xf;
  }
  else {
    iVar14 = b._8_4_ << 0x11;
    uVar15 = (uint)b._12_4_ >> 0xf;
    uVar12 = (uint)b._8_4_ >> 0xf | b._12_4_ << 0x11;
  }
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u128 abs_result@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u16 sign@[???] */
  if (((in_stack_00000030 & 0x7fff) == 0) && (c._8_4_ == 0 && c._12_4_ == 0)) {
    iVar10 = 0;
    uVar9 = 0;
    uVar13 = 0;
  }
  else if ((in_stack_00000030 & 0x7fff) == 0x7fff) {
    uVar13 = (uint)c._12_4_ >> 0xf | 0x7fff0000;
    iVar10 = c._8_4_ << 0x11;
    uVar9 = (uint)c._8_4_ >> 0xf | c._12_4_ << 0x11;
  }
  else if ((int)c._12_4_ < 0) {
    iVar10 = c._8_4_ << 0x11;
    uVar9 = (uint)c._8_4_ >> 0xf | c._12_4_ << 0x11;
    uVar13 = (uint)(in_stack_00000030 & 0x7fff) << 0x10 | (c._12_4_ & 0x7fff8000) >> 0xf;
  }
  else {
    iVar10 = c._8_4_ << 0x11;
    uVar13 = (uint)c._12_4_ >> 0xf;
    uVar9 = (uint)c._8_4_ >> 0xf | c._12_4_ << 0x11;
  }
  x._0_4_ = &local_20;
  x._8_4_ = (int)register0x00000074 + -0x40;
  x._12_4_ = (int)register0x00000074 + -0x30;
  auVar3._4_4_ = uVar12;
  auVar3._0_4_ = iVar14;
  auVar3._8_4_ = uVar15 | (uint)((ushort)c.mantissa & 0x8000) << 0x10;
  auVar3._12_4_ = 0;
  auVar4._4_4_ = uVar9;
  auVar4._0_4_ = iVar10;
  auVar4._8_4_ = uVar13 | (uint)(in_stack_00000030 & 0x8000) << 0x10;
  auVar4._12_4_ = 0;
  x._4_4_ = &local_50;
  fma_f128((f128)x,(f128)(auVar3 << 0x20),(f128)(auVar4 << 0x20));
                    /* Unresolved local var: u16 src_bits@[???]
                       Unresolved local var: u16 src_exp_bits@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: math.F80 res@[???] */
  uVar6 = 0x7fff;
  uVar12 = local_14 & 0x7fffffff;
  bVar2 = local_1c != 0;
  if (local_1c == 0) {
    bVar2 = local_20 != 0;
  }
  bVar1 = 0x7fff0000 < uVar12;
  if ((uVar12 ^ 0x7fff0000) == 0) {
    bVar1 = local_18 != 0;
  }
  if (local_18 == 0 && (uVar12 ^ 0x7fff0000) == 0) {
    bVar1 = bVar2;
  }
  uVar9 = local_1c >> 0x11 | local_18 << 0xf;
  uVar15 = local_14 << 0xf | local_18 >> 0x11 | 0x80000000;
  if (!bVar1) {
                    /* Unresolved local var: u128 round_bits@[???] */
    uVar13 = local_1c & 0x1ffff ^ 0x10000;
    bVar2 = 0x10000 < (local_1c & 0x1ffff);
    if (uVar13 == 0) {
      bVar2 = local_20 != 0;
    }
    uVar7 = uVar12 >> 0x10;
    uVar6 = (ushort)(uVar12 >> 0x10);
    if (bVar2) {
                    /* Unresolved local var: struct_{_u64,_u1_} ov@[???] */
      uVar9 = uVar9 + 1;
      uVar12 = uVar15 + (uVar9 == 0);
      uVar15 = 0x80000000;
      if (uVar9 != 0 || uVar12 != 0) {
        uVar15 = 0;
      }
      uVar15 = uVar15 | uVar12;
      uVar7 = (uVar9 == 0 && uVar12 == 0) + uVar7;
      uVar6 = (ushort)uVar7;
    }
    else if (local_20 == 0 && uVar13 == 0) {
                    /* Unresolved local var: struct_{_u64,_u1_} ov@[???] */
      uVar13 = uVar9 + (local_1c >> 0x11 & 1);
      uVar9 = (uint)(uVar13 < uVar9);
      uVar11 = uVar15 + uVar9;
      uVar12 = (uint)(uVar11 < uVar15);
      if (uVar9 == 0) {
        uVar12 = 0;
      }
      uVar15 = 0;
      if (uVar12 != 0) {
        uVar15 = 0x80000000;
      }
      uVar7 = uVar12 + uVar7;
      uVar6 = (ushort)uVar7;
      uVar15 = uVar15 | uVar11;
      uVar9 = uVar13;
    }
    if (uVar7 == 0) {
      uVar15 = uVar15 & 0x7fffffff;
      uVar6 = 0;
    }
  }
  uVar5 = 0x8000;
  puVar8[1] = uVar15;
  *puVar8 = uVar9;
  if (-1 < (int)local_14) {
    uVar5 = 0;
  }
  *(ushort *)(puVar8 + 2) = uVar6 | uVar5;
  return;
}

