
/* WARNING: Unknown calling convention */

void __fixunssfti(f32 a)

{
  int iVar1;
  uint *in_r0;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_28 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: u128 result@[???] */
  uVar7 = 0;
  local_28[0] = 0;
  uVar4 = (uint)ABS((float)a) >> 0x17;
  if (-1 < (int)a) {
    uVar3 = 0;
    uVar2 = 0;
    if (uVar4 < 0x7f) goto LAB_00058878;
    if (uVar4 == 0xff) {
      local_28[0] = 0xffffffff;
      uVar3 = 0xffffffff;
      uVar2 = 0xffffffff;
      uVar7 = 0xffffffff;
      goto LAB_00058878;
    }
    local_28[0] = (uint)a & 0x7fffff | 0x800000;
    if (0x95 < uVar4) {
      uVar4 = ((uint)a >> 0x17) + 0x6a;
      local_28[3] = 0;
      local_28[2] = 0;
      local_28[1] = 0;
      uVar2 = uVar4 & 0x1f;
      uVar6 = uVar2 ^ 0x1f;
      iVar1 = -(uVar4 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_28 + iVar1 + 4);
      uVar5 = *(uint *)((int)local_28 + iVar1 + 8);
      local_28[0] = *(uint *)((int)local_28 + iVar1) << uVar2;
      uVar3 = uVar4 << uVar2 | (*(uint *)((int)local_28 + iVar1) >> 1) >> uVar6;
      uVar7 = *(int *)((int)local_28 + iVar1 + 0xc) << uVar2 | (uVar5 >> 1) >> uVar6;
      uVar2 = uVar5 << uVar2 | (uVar4 >> 1) >> uVar6;
      goto LAB_00058878;
    }
    local_28[0] = local_28[0] >> (0x16 - ((uint)a >> 0x17) & 0x1f);
  }
  uVar3 = 0;
  uVar2 = 0;
LAB_00058878:
  *in_r0 = local_28[0];
  in_r0[1] = uVar3;
  in_r0[2] = uVar2;
  in_r0[3] = uVar7;
  return;
}

