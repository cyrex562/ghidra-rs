
/* WARNING: Unknown calling convention */

void __fixsfti(f32 a)

{
  bool bVar1;
  int iVar2;
  uint *in_r0;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  uint local_30 [4];
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sig_mask@[???]
                       Unresolved local var: u32 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u32 significand@[???]
                       Unresolved local var: i128 result@[???] */
  uVar3 = (uint)ABS((float)a) >> 0x17;
  if (uVar3 < 0x7f) {
    uVar4 = 0;
    uVar7 = 0;
    local_30[0] = 0;
    uVar3 = 0;
  }
  else if (uVar3 - 0xfe < 0xffffff80 || uVar3 == 0x7e) {
    uVar4 = ~((int)a >> 0x1f);
    uVar7 = (int)a >> 0x1f ^ 0x7fffffff;
    local_30[0] = uVar4;
    uVar3 = uVar4;
  }
  else {
    local_30[0] = (uint)a & 0x7fffff | 0x800000;
    if (uVar3 < 0x96) {
      uVar3 = 0;
      uVar7 = 0;
      local_30[0] = local_30[0] >> (0x16 - ((uint)a >> 0x17) & 0x1f);
      uVar4 = 0;
    }
    else {
      local_30[3] = 0;
      local_30[2] = 0;
      local_30[1] = 0;
      uVar3 = ((uint)a >> 0x17) + 0x6a;
      local_30[0] = uVar3 & 0x1f;
      uVar6 = local_30[0] ^ 0x1f;
      iVar2 = -(uVar3 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_30 + iVar2 + 4);
      uVar5 = *(uint *)((int)local_30 + iVar2 + 8);
      uVar3 = uVar4 << local_30[0] | (*(uint *)((int)local_30 + iVar2) >> 1) >> uVar6;
      uVar7 = *(int *)((int)local_30 + iVar2 + 0xc) << local_30[0] | (uVar5 >> 1) >> uVar6;
      uVar4 = uVar5 << local_30[0] | (uVar4 >> 1) >> uVar6;
      local_30[0] = *(uint *)((int)local_30 + iVar2) << local_30[0];
    }
    if (0x7fffffff < (uint)a) {
      bVar8 = local_30[0] == 0;
      local_30[0] = -local_30[0];
      bVar1 = -uVar3 < (uint)bVar8;
      uVar3 = -(uVar3 + !bVar8);
      uVar5 = -uVar4;
      uVar4 = -(uVar4 + !bVar1);
      uVar7 = -(uVar7 + (bVar1 <= uVar5));
    }
  }
  *in_r0 = local_30[0];
  in_r0[1] = uVar3;
  in_r0[2] = uVar4;
  in_r0[3] = uVar7;
  return;
}

