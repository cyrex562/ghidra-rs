
f64 __truncxfdf2(compiler_rt_f80__struct_2_Abi a)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  
  uVar4 = a._8_4_;
  uVar5 = a.mantissa._4_4_;
  uVar1 = (uint)a.mantissa;
                    /* Unresolved local var: u16 dst_bits@[???]
                       Unresolved local var: u16 dst_exp_bits@[???]
                       Unresolved local var: math.F80 a_rep@[???]
                       Unresolved local var: u16 sign@[DW_OP_breg2(r2): 0; DW_OP_constu:
                       18446744073709518848; DW_OP_and; DW_OP_stack_value]
                       Unresolved local var: u64 abs_result@[???]
                       Unresolved local var: u64 result@[???] */
  uVar7 = uVar4 & 0x7fff;
  uVar8 = uVar5 & 0x7fffffff;
  if ((uVar7 - 0x3c01 & 0xffff) < (uVar7 - 0x43ff & 0xffff)) {
                    /* Unresolved local var: u64 round_bits@[???] */
    uVar2 = uVar1 >> 0xb | uVar5 << 0x15;
    uVar5 = uVar8 >> 0xb | uVar4 << 0x14;
    if ((uVar1 & 0x7ff) < 0x401) {
      uVar5 = uVar5 + 0x40000000;
      if ((uVar1 & 0x7ff) == 0x400) {
        uVar1 = uVar1 >> 0xb & 1;
        bVar9 = CARRY4(uVar2,uVar1);
        iVar3 = uVar2 + uVar1;
        goto LAB_0005b8a0;
      }
    }
    else {
      bVar9 = 0xfffffffe < uVar2;
      uVar2 = uVar2 + 1;
      uVar5 = uVar5 + 0x40000000 + (uint)bVar9;
    }
  }
  else {
    if ((uVar7 == 0x7fff) && (uVar1 != 0 || uVar8 != 0)) {
      return (f64)CONCAT44(uVar5 >> 0xb | 0x7ff80000 | (uVar4 & 0x8000) << 0x10,
                           uVar1 >> 0xb | uVar5 << 0x15);
    }
    if (0x43fe < uVar7) {
      return (f64)((ulonglong)((uVar4 & 0x8000) << 0x10 | 0x7ff00000) << 0x20);
    }
                    /* Unresolved local var: u16 shift@[???] */
    uVar2 = 0;
    uVar5 = 0;
    if (0x3bc0 < uVar7) {
                    /* Unresolved local var: u1 sticky@[???]
                       Unresolved local var: u64 round_bits@[???] */
      uVar5 = -uVar4 & 0x3f;
      uVar7 = uVar5 - 0x20;
      bVar9 = -1 < (int)uVar7;
      iVar3 = uVar1 << uVar5;
      if (bVar9) {
        iVar3 = 0;
      }
      uVar6 = uVar1 >> (0x20 - uVar5 & 0xff) | uVar8 << uVar5;
      if (bVar9) {
        uVar6 = uVar1 << (uVar7 & 0xff);
      }
      uVar1 = uVar1 >> uVar5 | uVar8 << (0x20 - uVar5 & 0xff);
      uVar5 = uVar8 >> uVar5;
      if (bVar9) {
        uVar1 = uVar8 >> (uVar7 & 0xff);
        uVar5 = 0;
      }
      uVar2 = uVar1 >> 0xb | uVar5 << 0x15;
      uVar7 = uVar1 & 0x7ff | (uint)(iVar3 != 0 || uVar6 != 0);
      uVar5 = uVar5 >> 0xb;
      if (uVar7 < 0x401) {
        if (uVar7 != 0x400) goto LAB_0005b820;
        uVar1 = uVar1 >> 0xb & 1;
        bVar9 = CARRY4(uVar1,uVar2);
        iVar3 = uVar1 + uVar2;
      }
      else {
        bVar9 = 0xfffffffe < uVar2;
        iVar3 = uVar2 + 1;
      }
LAB_0005b8a0:
      return (f64)CONCAT44(uVar5 + bVar9 | (uVar4 & 0x8000) << 0x10,iVar3);
    }
  }
LAB_0005b820:
  return (f64)CONCAT44(uVar5 | (uVar4 & 0x8000) << 0x10,uVar2);
}

