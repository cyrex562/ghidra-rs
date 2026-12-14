
void add_and_denorm128(f128 a,f128 b,i32 scale)

{
  bool bVar1;
  undefined1 b_00 [16];
  uint uVar2;
  int iVar3;
  undefined4 *puVar4;
  int iVar5;
  int *piVar6;
  int *piVar7;
  undefined1 a_00 [16];
  undefined1 x [16];
  uint local_58;
  int local_54;
  int *local_50;
  uint local_4c;
  int in_stack_ffffffb8;
  int in_stack_ffffffbc;
  int in_stack_ffffffc0;
  uint in_stack_ffffffc4;
  uint local_38;
  int local_34;
  int *local_30;
  uint local_2c;
  undefined4 local_28;
  undefined4 local_24;
  undefined4 local_20;
  undefined4 local_1c;
  
                    /* Unresolved local var: compiler_rt.fma.dd128 sum@[???] */
  iVar5 = SUB164((undefined1  [16])a >> 0x60,0);
  a_00._4_4_ = SUB164((undefined1  [16])a >> 0x20,0);
  puVar4 = SUB164(a,0);
  b_00._4_4_ = in_stack_ffffffbc;
  b_00._0_4_ = in_stack_ffffffb8;
  b_00._8_4_ = in_stack_ffffffc0;
  b_00._12_4_ = in_stack_ffffffc4;
  a_00._0_4_ = &local_58;
  a_00._8_8_ = SUB168((undefined1  [16])a >> 0x40,0);
  dd_add128((f128)a_00,(f128)b_00);
  uVar2 = in_stack_ffffffc4 & 0x7fffffff;
  iVar3 = in_stack_ffffffbc;
                    /* Unresolved local var: u128 bAbs@[???]
                       Unresolved local var: u128 aAbs@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u128 signBit@[???]
                       Unresolved local var: u128 absMask@[???]
                       Unresolved local var: u128 infRep@[???]
                       Unresolved local var: i128 bInt@[???] */
  if (in_stack_ffffffbc == 0) {
    iVar3 = in_stack_ffffffb8;
  }
  bVar1 = 0x7fff0000 < uVar2;
  if ((uVar2 ^ 0x7fff0000) == 0) {
    bVar1 = in_stack_ffffffc0 != 0;
  }
  if (in_stack_ffffffc0 == 0 && (uVar2 ^ 0x7fff0000) == 0) {
    bVar1 = iVar3 != 0;
  }
  if (bVar1) {
    piVar6 = &__anon_973094272;
  }
  else if ((in_stack_ffffffb8 == 0 && in_stack_ffffffc0 == 0) &&
           (in_stack_ffffffbc == 0 && uVar2 == 0)) {
    piVar6 = &__anon_973094274;
  }
  else {
    piVar6 = &__anon_973094277;
    if ((int)in_stack_ffffffc4 < 0) {
      piVar6 = &__anon_973094276;
    }
  }
                    /* Unresolved local var: u128 uhii@[???]
                       Unresolved local var: i32 bits_lost@[???] */
  if ((((piVar6[1] & 1U) == 0) || (*piVar6 != 0)) &&
     (piVar6 = (int *)(uint)((local_58 & 1) == 0),
     piVar6 != (int *)(uint)((local_4c & 0x7fffffff) >> 0x10 != -iVar5))) {
    uVar2 = (in_stack_ffffffc4 ^ local_4c) >> 0x1e & 2;
    piVar6 = (int *)(uint)(local_58 < uVar2);
    local_58 = (local_58 - uVar2) + 1;
    iVar3 = local_54 - (int)piVar6;
    if (local_54 != 0) {
      piVar6 = (int *)0x0;
    }
    piVar7 = (int *)((int)local_50 - (int)piVar6);
    bVar1 = local_50 < piVar6;
    local_54 = iVar3 + (uint)(local_58 == 0);
    local_50 = (int *)((int)piVar7 + (uint)(local_58 == 0 && local_54 == 0));
    local_4c = (local_4c - bVar1) + (uint)(local_50 < piVar7);
  }
  x._0_4_ = &local_28;
  x._4_4_ = &local_38;
  x._12_4_ = piVar6;
  x._8_4_ = iVar5;
  local_38 = local_58;
  local_34 = local_54;
  local_30 = local_50;
  local_2c = local_4c;
  ldexp__func_39((f128)x,in_stack_ffffffb8);
  puVar4[3] = local_1c;
  puVar4[2] = local_20;
  puVar4[1] = local_24;
  *puVar4 = local_28;
  return;
}

