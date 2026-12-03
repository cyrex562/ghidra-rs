
void __fixtfti(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  bool bVar1;
  int iVar2;
  uint *puVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  bool bVar11;
  uint in_stack_00000004;
  uint local_60 [4];
  undefined4 local_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  uint local_30 [4];
  
  puVar3 = (uint *)a.lo;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: i128 result@[???] */
  uVar7 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
  if (uVar7 < 0x3fff) {
    uVar4 = 0;
    uVar6 = 0;
    uVar7 = 0;
    uVar10 = 0;
  }
  else if (uVar7 - 0x407e < 0xffffff80 || uVar7 == 0x3ffe) {
    uVar4 = ~((int)in_stack_00000004 >> 0x1f);
    uVar6 = (int)in_stack_00000004 >> 0x1f ^ 0x7fffffff;
    uVar7 = uVar4;
    uVar10 = uVar4;
  }
  else {
    local_30[3] = in_stack_00000004 & 0xffff | 0x10000;
    if (uVar7 < 0x406f) {
      local_60[3] = local_30[3];
      uVar7 = 0x6f - (in_stack_00000004 >> 0x10);
      local_60[0] = (uint)a.hi;
      local_60[1] = a.hi._4_4_;
      local_44 = 0;
      local_48 = 0;
      local_4c = 0;
      local_50 = 0;
      uVar5 = (uVar7 & 0x7f) >> 5;
      uVar7 = uVar7 & 0x1f;
      uVar8 = uVar7 ^ 0x1f;
      uVar4 = local_60[uVar5 + 2] >> uVar7 | (local_60[uVar5 + 3] << 1) << uVar8;
      uVar10 = local_60[uVar5 + 1] >> uVar7 | (local_60[uVar5 + 2] << 1) << uVar8;
      uVar6 = local_60[uVar5 + 3] >> uVar7;
      uVar7 = local_60[uVar5] >> uVar7 | (local_60[uVar5 + 1] << 1) << uVar8;
    }
    else {
      local_30[0] = (uint)a.hi;
      uVar7 = (in_stack_00000004 >> 0x10) + 0x11;
      local_30[1] = a.hi._4_4_;
      local_34 = 0;
      local_38 = 0;
      uVar8 = uVar7 & 0x1f;
      local_3c = 0;
      uVar9 = uVar8 ^ 0x1f;
      local_40 = 0;
      iVar2 = -(uVar7 >> 3 & 0xc);
      uVar6 = *(uint *)((int)local_60 + iVar2 + 0x30);
      uVar4 = *(uint *)((int)local_60 + iVar2 + 0x34);
      uVar5 = *(uint *)((int)local_60 + iVar2 + 0x38);
      uVar7 = uVar6 << uVar8;
      uVar10 = uVar4 << uVar8 | (uVar6 >> 1) >> uVar9;
      uVar6 = *(int *)((int)local_60 + iVar2 + 0x3c) << uVar8 | (uVar5 >> 1) >> uVar9;
      uVar4 = uVar5 << uVar8 | (uVar4 >> 1) >> uVar9;
    }
    if (0x7fffffff < in_stack_00000004) {
      bVar11 = uVar7 == 0;
      uVar7 = -uVar7;
      bVar1 = -uVar10 < (uint)bVar11;
      uVar10 = -(uVar10 + !bVar11);
      uVar5 = -uVar4;
      uVar4 = -(uVar4 + !bVar1);
      uVar6 = -(uVar6 + (bVar1 <= uVar5));
    }
  }
  *puVar3 = uVar7;
  puVar3[1] = uVar10;
  puVar3[2] = uVar4;
  puVar3[3] = uVar6;
  return;
}

