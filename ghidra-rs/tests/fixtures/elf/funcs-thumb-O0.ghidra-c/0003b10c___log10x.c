
void __log10x(compiler_rt_f80__struct_2_Abi a)

{
  bool bVar1;
  uint *puVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  f128 in_q0;
  int local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  
  puVar2 = (uint *)a.mantissa;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: u64 src_int_bit@[???]
                       Unresolved local var: u64 src_sig_mask@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u128 abs_result@[???] */
  log10_f128(in_q0);
                    /* Unresolved local var: u16 src_bits@[???]
                       Unresolved local var: u16 src_exp_bits@[???]
                       Unresolved local var: math.F80 res@[???] */
  uVar6 = local_24 & 0x7fffffff;
  uVar7 = local_2c >> 0x11 | local_28 << 0xf;
  uVar4 = local_24 << 0xf | local_28 >> 0x11 | 0x80000000;
  uVar3 = 0x7fff;
  if (0x7ffeffff < uVar6 &&
      (uint)(-local_28 < (uint)(-local_2c < (uint)(local_30 == 0))) <= 0x7fff0000 - uVar6)
  goto LAB_0003b260;
                    /* Unresolved local var: u128 round_bits@[???] */
  uVar5 = local_2c & 0x1ffff;
  uVar6 = uVar6 >> 0x10;
  if (uVar5 < 0x10000 || 0x10000 - uVar5 < (uint)(local_30 == 0)) {
    if (local_30 == 0 && uVar5 == 0x10000) {
      uVar5 = local_2c >> 0x11 & 1;
      bVar8 = CARRY4(uVar7,uVar5);
      uVar7 = uVar7 + uVar5;
      goto LAB_0003b23c;
    }
  }
  else {
    bVar8 = 0xfffffffe < uVar7;
    uVar7 = uVar7 + 1;
LAB_0003b23c:
    bVar1 = CARRY4(uVar4,(uint)bVar8);
    uVar4 = uVar4 + bVar8;
    uVar6 = uVar6 + bVar1;
    if (bVar1) {
      uVar4 = uVar4 | 0x80000000;
    }
  }
  uVar3 = (ushort)uVar6;
  if (uVar6 == 0) {
    uVar4 = uVar4 & 0x7fffffff;
    uVar3 = 0;
  }
LAB_0003b260:
  *puVar2 = uVar7;
  if (0x7fffffff < local_24) {
    uVar3 = uVar3 | 0x8000;
  }
  puVar2[1] = uVar4;
  *(ushort *)(puVar2 + 2) = uVar3;
  return;
}

