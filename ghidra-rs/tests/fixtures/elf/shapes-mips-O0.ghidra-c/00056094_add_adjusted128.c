
void add_adjusted128(f128 a,f128 b)

{
  bool bVar1;
  int iVar2;
  undefined1 b_00 [16];
  uint uVar3;
  uint uVar4;
  uint *puVar5;
  int *piVar6;
  undefined1 a_00 [16];
  uint local_30;
  uint local_2c;
  uint local_28;
  uint local_24;
  int in_stack_ffffffe0;
  int in_stack_ffffffe4;
  int in_stack_ffffffe8;
  uint in_stack_ffffffec;
  
                    /* Unresolved local var: compiler_rt.fma.dd128 sum@[???] */
  a_00._4_4_ = SUB164((undefined1  [16])a >> 0x20,0);
  puVar5 = SUB164(a,0);
  b_00._4_4_ = in_stack_ffffffe4;
  b_00._0_4_ = in_stack_ffffffe0;
  b_00._8_4_ = in_stack_ffffffe8;
  b_00._12_4_ = in_stack_ffffffec;
  a_00._0_4_ = &local_30;
  a_00._8_8_ = SUB168((undefined1  [16])a >> 0x40,0);
  dd_add128((f128)a_00,(f128)b_00);
  uVar3 = in_stack_ffffffec & 0x7fffffff;
  iVar2 = in_stack_ffffffe4;
                    /* Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???] */
  if (in_stack_ffffffe4 == 0) {
    iVar2 = in_stack_ffffffe0;
  }
  bVar1 = 0x7fff0000 < uVar3;
  if ((uVar3 ^ 0x7fff0000) == 0) {
    bVar1 = in_stack_ffffffe8 != 0;
  }
  if (in_stack_ffffffe8 == 0 && (uVar3 ^ 0x7fff0000) == 0) {
    bVar1 = iVar2 != 0;
  }
  if (bVar1) {
    piVar6 = &__anon_973094272;
  }
  else if ((in_stack_ffffffe0 == 0 && in_stack_ffffffe8 == 0) &&
           (in_stack_ffffffe4 == 0 && uVar3 == 0)) {
    piVar6 = &__anon_973094274;
  }
  else {
    piVar6 = &__anon_973094277;
    if ((int)in_stack_ffffffec < 0) {
      piVar6 = &__anon_973094276;
    }
  }
  if (((piVar6[1] & 1U) == 0) || (*piVar6 != 0)) {
                    /* Unresolved local var: u128 uhii@[???] */
    if ((local_30 & 1) == 0) {
      uVar4 = local_30 | 1;
      uVar3 = (in_stack_ffffffec ^ local_24) >> 0x1e;
      local_30 = uVar4 - uVar3;
      uVar3 = (uint)(uVar4 < uVar3);
      uVar4 = local_2c - uVar3;
      if (local_2c != 0) {
        uVar3 = 0;
      }
      local_24 = local_24 - (local_28 < uVar3);
      local_2c = uVar4;
      local_28 = local_28 - uVar3;
    }
  }
  else {
  }
  puVar5[2] = local_28;
  *puVar5 = local_30;
  puVar5[3] = local_24;
  puVar5[1] = local_2c;
  return;
}

