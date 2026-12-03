
void __fixunstfti(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  int iVar1;
  uint *puVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  uint in_stack_00000004;
  uint local_58 [4];
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  undefined4 local_30;
  undefined4 local_2c;
  uint local_28 [4];
  
  puVar2 = (uint *)a.lo;
  uVar6 = 0;
  uVar8 = 0;
                    /* Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u128 result@[???] */
  uVar5 = (in_stack_00000004 & 0x7fffffff) >> 0x10;
  if ((int)in_stack_00000004 < 0) {
    *puVar2 = 0;
    puVar2[1] = 0;
    puVar2[2] = 0;
    puVar2[3] = 0;
    return;
  }
  uVar3 = 0;
  uVar4 = 0;
  if (0x3ffe < uVar5) {
    if (0xffffff7f < uVar5 - 0x407f) {
      local_28[3] = in_stack_00000004 & 0xffff | 0x10000;
      if (uVar5 < 0x406f) {
        local_58[3] = local_28[3];
        uVar5 = 0x6f - (in_stack_00000004 >> 0x10);
        local_58[0] = (uint)a.hi;
        local_58[1] = a.hi._4_4_;
        local_3c = 0;
        local_40 = 0;
        local_44 = 0;
        local_48 = 0;
        uVar6 = (uVar5 & 0x7f) >> 5;
        uVar5 = uVar5 & 0x1f;
        uVar9 = uVar5 ^ 0x1f;
        uVar8 = local_58[uVar6 + 1];
        uVar3 = local_58[uVar6 + 2];
        uVar4 = local_58[uVar6 + 3];
        *puVar2 = local_58[uVar6] >> uVar5 | (uVar8 << 1) << uVar9;
        puVar2[1] = uVar8 >> uVar5 | (uVar3 << 1) << uVar9;
        puVar2[2] = uVar3 >> uVar5 | (uVar4 << 1) << uVar9;
        puVar2[3] = uVar4 >> uVar5;
        return;
      }
      local_28[0] = (uint)a.hi;
      uVar5 = (in_stack_00000004 >> 0x10) + 0x11;
      local_28[1] = a.hi._4_4_;
      local_2c = 0;
      local_30 = 0;
      local_34 = 0;
      local_38 = 0;
      uVar6 = uVar5 & 0x1f;
      iVar1 = -(uVar5 >> 3 & 0xc);
      uVar5 = *(uint *)((int)local_58 + iVar1 + 0x30);
      uVar4 = uVar6 ^ 0x1f;
      uVar3 = *(uint *)((int)local_58 + iVar1 + 0x34);
      iVar7 = *(int *)((int)local_58 + iVar1 + 0x3c);
      uVar8 = *(uint *)((int)local_58 + iVar1 + 0x38);
      *puVar2 = uVar5 << uVar6;
      puVar2[1] = uVar3 << uVar6 | (uVar5 >> 1) >> uVar4;
      puVar2[2] = uVar8 << uVar6 | (uVar3 >> 1) >> uVar4;
      puVar2[3] = iVar7 << uVar6 | (uVar8 >> 1) >> uVar4;
      return;
    }
    uVar8 = 0xffffffff;
    uVar3 = 0xffffffff;
    uVar4 = 0xffffffff;
    uVar6 = 0xffffffff;
  }
  *puVar2 = uVar8;
  puVar2[1] = uVar3;
  puVar2[2] = uVar4;
  puVar2[3] = uVar6;
  return;
}

