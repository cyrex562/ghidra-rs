
/* WARNING: Removing unreachable block (ram,0x0002c158) */
/* WARNING: Removing unreachable block (ram,0x0002c14c) */
/* WARNING: Removing unreachable block (ram,0x0002c160) */
/* WARNING: Removing unreachable block (ram,0x0002c170) */

void __truncx(compiler_rt_f80__struct_2_Abi x)

{
  uint *puVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  f128 in_q0;
  f128 in_q1;
  uint in_stack_00000000;
  uint local_74 [9];
  uint local_50;
  uint local_4c;
  undefined8 local_48;
  undefined8 uStack_40;
  
  uVar3 = x._12_4_;
  uVar8 = x._8_4_;
  puVar1 = (uint *)x.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: u128 abs_result@[???] */
  uVar7 = in_stack_00000000 & 0x7fff;
  if (uVar7 == 0 && (uVar8 == 0 && uVar3 == 0)) {
    uVar8 = 0;
    uVar6 = 0;
    uVar3 = 0;
  }
  else {
    if (uVar7 == 0x7fff) {
      uVar6 = uVar8 >> 0xf | uVar3 << 0x11;
      uVar3 = uVar3 >> 0xf | 0x7fff0000;
    }
    else {
      if (-1 < (int)uVar3) {
        uVar6 = uVar8 >> 0xf | uVar3 << 0x11;
        uVar8 = uVar8 << 0x11;
        uVar3 = uVar3 >> 0xf;
        goto LAB_0002bff4;
      }
      uVar6 = uVar8 >> 0xf | uVar3 << 0x11;
      uVar3 = uVar7 << 0x10 | (uVar3 & 0x7fff8000) >> 0xf;
    }
    uVar8 = uVar8 << 0x11;
  }
LAB_0002bff4:
                    /* Unresolved local var: u128 m@[???]
                       Unresolved local var: i32 e@[???] */
  uVar7 = uVar3 >> 0x10;
  uVar3 = uVar3 | (in_stack_00000000 & 0x8000) << 0x10;
  if (uVar7 < 0x406f) {
    local_74[2] = 0xffffffff;
    local_74[1] = 0xffffffff;
    local_74[0] = 0xffffffff;
    uVar4 = uVar7 - 0x3fef;
    local_74[6] = 0;
    if (uVar7 < 0x3fff) {
      uVar4 = 1;
    }
    uVar7 = uVar4 & 0x1f;
    local_74[5] = 0;
    local_74[4] = 0;
    local_74[3] = 0;
    uVar4 = (uVar4 & 0x7f) >> 5;
    uVar5 = local_74[uVar4 + 2];
    uVar9 = local_74[uVar4] >> uVar7 | (local_74[uVar4 + 1] << 1) << (uVar7 ^ 0x1f);
    uVar4 = local_74[uVar4 + 1] >> uVar7 | (uVar5 << 1) << (uVar7 ^ 0x1f);
    if ((uVar4 & uVar6) != 0 || ((uVar9 & uVar8) != 0 || (uVar3 & uVar5 >> uVar7) != 0)) {
      local_48 = DAT_0002c1a0;
      uStack_40 = DAT_0002c1a8;
      local_74[7] = 0;
      local_74[8] = uVar8;
      local_50 = uVar6;
      local_4c = uVar3;
      add_f128(in_q0,in_q1);
      uVar8 = uVar8 & ~uVar9;
      uVar6 = uVar6 & ~uVar4;
      uVar3 = uVar3 & ~(uVar5 >> uVar7);
    }
  }
                    /* Unresolved local var: u16 src_bits@[???]
                       Unresolved local var: u16 src_exp_bits@[???]
                       Unresolved local var: math.F80 res@[???] */
  uVar4 = uVar3 & 0x7fffffff;
  uVar7 = uVar3 << 0xf | uVar6 >> 0x11 | 0x80000000;
  uVar2 = 0x7fff;
                    /* Unresolved local var: u128 round_bits@[???] */
  if ((uVar4 < 0x7fff0000 || 0x7fff0000 - uVar4 < (uint)(-uVar6 < (uint)(uVar8 == 0))) &&
     (uVar2 = (ushort)(uVar4 >> 0x10), uVar4 >> 0x10 == 0)) {
    uVar7 = uVar3 << 0xf & 0x7fffffff | uVar6 >> 0x11;
    uVar2 = 0;
  }
  *puVar1 = uVar8 >> 0x11 | uVar6 << 0xf;
  puVar1[1] = uVar7;
  if (0x7fffffff < uVar3) {
    uVar2 = uVar2 | 0x8000;
  }
  *(ushort *)(puVar1 + 2) = uVar2;
  return;
}

