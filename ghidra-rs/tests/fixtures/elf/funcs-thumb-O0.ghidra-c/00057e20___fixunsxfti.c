
void __fixunsxfti(compiler_rt_f80__struct_2_Abi a)

{
  uint *puVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint in_stack_00000000;
  uint local_60 [16];
  
  puVar1 = (uint *)a.mantissa;
  uVar8 = 0;
                    /* Unresolved local var: compiler_rt.f80__struct_2.Repr repr@[???] */
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: u128 result@[???] */
  if ((short)in_stack_00000000 < 0) {
    *puVar1 = 0;
    puVar1[1] = 0;
    puVar1[2] = 0;
    puVar1[3] = 0;
    return;
  }
  uVar2 = in_stack_00000000 & 0x7fff;
  uVar4 = 0;
  uVar5 = 0;
  uVar7 = 0;
  if (0x3ffe < uVar2) {
    if (uVar2 < 0x407f) {
      if (uVar2 < 0x403e) {
        local_60[7] = 0;
        local_60[6] = 0;
        local_60[5] = 0;
        local_60[4] = 0;
        local_60[3] = 0;
        local_60[0] = a._8_4_;
        local_60[1] = a._12_4_;
        local_60[2] = 0;
        uVar4 = (0x3e - uVar2 & 0x7f) >> 5;
        uVar8 = 0x3e - uVar2 & 0x1f;
        uVar2 = local_60[uVar4 + 1];
        uVar7 = local_60[uVar4 + 2];
        uVar6 = local_60[uVar4 + 3];
        uVar5 = uVar8 ^ 0x1f;
        *puVar1 = local_60[uVar4] >> uVar8 | (uVar2 << 1) << uVar5;
        puVar1[1] = uVar2 >> uVar8 | (uVar7 << 1) << uVar5;
        puVar1[2] = (uVar7 >> uVar8 | (uVar6 << 1) << uVar5) & 0xffff;
        puVar1[3] = 0;
        return;
      }
      local_60[0xc] = a._8_4_;
      local_60[0xd] = a._12_4_;
      local_60[0xe] = 0;
      local_60[0xf] = 0;
      local_60[0xb] = 0;
      uVar8 = uVar2 + 0x42 & 0x1f;
      local_60[10] = 0;
      uVar7 = uVar8 ^ 0x1f;
      local_60[9] = 0;
      local_60[8] = 0;
      iVar3 = -(uVar2 + 0x42 >> 3 & 0xc);
      uVar2 = *(uint *)((int)local_60 + iVar3 + 0x30);
      uVar5 = *(uint *)((int)local_60 + iVar3 + 0x34);
      uVar4 = *(uint *)((int)local_60 + iVar3 + 0x38);
      iVar3 = *(int *)((int)local_60 + iVar3 + 0x3c);
      *puVar1 = uVar2 << uVar8;
      puVar1[1] = uVar5 << uVar8 | (uVar2 >> 1) >> uVar7;
      puVar1[2] = uVar4 << uVar8 | (uVar5 >> 1) >> uVar7;
      puVar1[3] = iVar3 << uVar8 | (uVar4 >> 1) >> uVar7;
      return;
    }
    uVar8 = 0xffffffff;
    uVar4 = 0xffffffff;
    uVar5 = 0xffffffff;
    uVar7 = 0xffffffff;
  }
  *puVar1 = uVar8;
  puVar1[1] = uVar4;
  puVar1[2] = uVar5;
  puVar1[3] = uVar7;
  return;
}

