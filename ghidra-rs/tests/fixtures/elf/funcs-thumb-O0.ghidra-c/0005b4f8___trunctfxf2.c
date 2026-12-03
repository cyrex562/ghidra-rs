
void __trunctfxf2(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  bool bVar1;
  uint *puVar2;
  ushort uVar3;
  int iVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  bool bVar10;
  uint in_stack_00000000;
  uint in_stack_00000004;
  
  uVar5 = a.hi._4_4_;
  iVar4 = (int)a.hi;
  puVar2 = (uint *)a.lo;
                    /* Unresolved local var: u16 src_bits@[???]
                       Unresolved local var: u16 src_exp_bits@[???]
                       Unresolved local var: math.F80 res@[???] */
  uVar8 = in_stack_00000004 & 0x7fffffff;
  uVar9 = uVar5 >> 0x11 | in_stack_00000000 << 0xf;
  uVar7 = in_stack_00000004 << 0xf | in_stack_00000000 >> 0x11 | 0x80000000;
  uVar3 = 0x7fff;
  if (0x7ffeffff < uVar8 &&
      (uint)(-in_stack_00000000 < (uint)(-uVar5 < (uint)(iVar4 == 0))) <= 0x7fff0000 - uVar8)
  goto LAB_0005b598;
                    /* Unresolved local var: u128 round_bits@[???] */
  uVar6 = uVar5 & 0x1ffff;
  uVar8 = uVar8 >> 0x10;
  if (uVar6 < 0x10000 || 0x10000 - uVar6 < (uint)(iVar4 == 0)) {
    if (iVar4 == 0 && uVar6 == 0x10000) {
      uVar5 = uVar5 >> 0x11 & 1;
      bVar10 = CARRY4(uVar9,uVar5);
      uVar9 = uVar9 + uVar5;
      goto LAB_0005b574;
    }
  }
  else {
    bVar10 = 0xfffffffe < uVar9;
    uVar9 = uVar9 + 1;
LAB_0005b574:
    bVar1 = CARRY4(uVar7,(uint)bVar10);
    uVar7 = uVar7 + bVar10;
    uVar8 = uVar8 + bVar1;
    if (bVar1) {
      uVar7 = uVar7 | 0x80000000;
    }
  }
  uVar3 = (ushort)uVar8;
  if (uVar8 == 0) {
    uVar7 = uVar7 & 0x7fffffff;
    uVar3 = 0;
  }
LAB_0005b598:
  *puVar2 = uVar9;
  if (0x7fffffff < in_stack_00000004) {
    uVar3 = uVar3 | 0x8000;
  }
  puVar2[1] = uVar7;
  *(ushort *)(puVar2 + 2) = uVar3;
  return;
}

