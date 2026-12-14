
/* WARNING: Removing unreachable block (ram,0x00034d40) */
/* WARNING: Removing unreachable block (ram,0x00034d58) */
/* WARNING: Removing unreachable block (ram,0x00034d5c) */
/* WARNING: Removing unreachable block (ram,0x00034d60) */
/* WARNING: Removing unreachable block (ram,0x00034d64) */
/* WARNING: Removing unreachable block (ram,0x00034d78) */
/* WARNING: Removing unreachable block (ram,0x00034d00) */
/* WARNING: Removing unreachable block (ram,0x00034d14) */
/* WARNING: Removing unreachable block (ram,0x00034d18) */
/* WARNING: Removing unreachable block (ram,0x00034d30) */

void __truncx(compiler_rt_f80__struct_2_Abi x)

{
  bool bVar1;
  uint uVar2;
  ushort uVar3;
  ushort uVar4;
  uint *puVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  undefined1 a [16];
  ushort in_stack_00000010;
  uint local_74;
  undefined4 local_58;
  uint local_54;
  uint local_50;
  uint local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined1 local_38 [16];
  
  uVar6 = x._12_4_;
  uVar10 = x._8_4_;
  puVar5 = (uint *)x.mantissa;
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u128 abs_result@[???] */
  if (((in_stack_00000010 & 0x7fff) == 0) && (uVar10 == 0 && uVar6 == 0)) {
    uVar9 = 0;
    uVar10 = 0;
    uVar8 = 0;
  }
  else if ((in_stack_00000010 & 0x7fff) == 0x7fff) {
    uVar9 = uVar10 << 0x11;
    uVar8 = uVar6 >> 0xf | 0x7fff0000;
    uVar10 = uVar10 >> 0xf | uVar6 << 0x11;
  }
  else if ((int)uVar6 < 0) {
    uVar9 = uVar10 << 0x11;
    uVar10 = uVar10 >> 0xf | uVar6 << 0x11;
    uVar8 = (uint)(in_stack_00000010 & 0x7fff) << 0x10 | (uVar6 & 0x7fff8000) >> 0xf;
  }
  else {
    uVar9 = uVar10 << 0x11;
    uVar10 = uVar10 >> 0xf | uVar6 << 0x11;
    uVar8 = uVar6 >> 0xf;
  }
                    /* Unresolved local var: u128 m@[???]
                       Unresolved local var: i32 e@[???] */
  uVar6 = uVar8 >> 0x10;
  uVar8 = uVar8 | (uint)(in_stack_00000010 & 0x8000) << 0x10;
  if (uVar6 < 0x406f) {
    uVar2 = uVar6 - 0x3fef;
    if (uVar6 < 0x3fff) {
      uVar2 = 1;
    }
    local_74 = 0xffffffff;
    uVar6 = uVar2 >> 3 & 0xc;
    uVar7 = uVar2 & 0x1f ^ 0x1f;
    a._12_4_ = *(uint *)(local_38 + (uVar6 - 0x3c)) >> (uVar2 & 0x1f);
    uVar12 = *(uint *)(local_38 + (uVar6 - 0x34)) >> (uVar2 & 0x1f);
    uVar11 = a._12_4_ | (*(uint *)(local_38 + (uVar6 - 0x38)) << 1) << uVar7;
    uVar6 = *(uint *)(local_38 + (uVar6 - 0x38)) >> (uVar2 & 0x1f) |
            (*(uint *)(local_38 + (uVar6 - 0x34)) << 1) << uVar7;
    if ((uVar6 & uVar10) != 0 || ((uVar11 & uVar9) != 0 || (uVar12 & uVar8) != 0)) {
      a._4_4_ = &local_58;
      local_40 = 0;
      local_58 = 0;
      local_3c = 0x40770000;
      local_44 = 0;
      local_48 = 0;
      a._0_4_ = local_38;
      a._8_4_ = &local_48;
      local_54 = uVar9;
      local_50 = uVar10;
      local_4c = uVar8;
      add_f128((f128)a,(f128)ZEXT816(0xffffffffffffffff));
      uVar9 = uVar9 & ~uVar11;
      uVar8 = uVar8 & ~uVar12;
      uVar10 = uVar10 & ~uVar6;
    }
  }
                    /* Unresolved local var: u16 src_bits@[???]
                       Unresolved local var: u16 src_exp_bits@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: math.F80 res@[???] */
  uVar6 = uVar8 & 0x7fffffff;
  bVar1 = 0x7fff0000 < uVar6;
  if ((uVar6 ^ 0x7fff0000) == 0) {
    bVar1 = uVar10 != 0;
  }
  if (uVar10 == 0 && (uVar6 ^ 0x7fff0000) == 0) {
    bVar1 = uVar9 != 0;
  }
  uVar2 = uVar8 << 0xf | uVar10 >> 0x11 | 0x80000000;
  uVar3 = 0x7fff;
                    /* Unresolved local var: u128 round_bits@[???] */
  if ((!bVar1) && (uVar3 = (ushort)(uVar6 >> 0x10), uVar6 >> 0x10 == 0)) {
    uVar2 = uVar8 << 0xf & 0x7fffffff | uVar10 >> 0x11;
    uVar3 = 0;
  }
  puVar5[1] = uVar2;
  uVar4 = 0x8000;
  *puVar5 = uVar9 >> 0x11 | uVar10 << 0xf;
  if (-1 < (int)uVar8) {
    uVar4 = 0;
  }
  *(ushort *)(puVar5 + 2) = uVar3 | uVar4;
  return;
}

