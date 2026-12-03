
void __fixxfti(compiler_rt_f80__struct_2_Abi a)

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
  uint in_stack_00000000;
  uint local_60 [16];
  
  puVar3 = (uint *)a.mantissa;
                    /* Unresolved local var: u80 significand@[???]
                       Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u80 sig_mask@[???]
                       Unresolved local var: i128 result@[???] */
  uVar4 = in_stack_00000000 & 0x7fff;
  if (uVar4 < 0x3fff) {
    uVar5 = 0;
    uVar7 = 0;
    uVar4 = 0;
    uVar10 = 0;
  }
  else if (uVar4 < 0x407e) {
    if (uVar4 < 0x403e) {
      uVar7 = 0;
      local_60[7] = 0;
      local_60[6] = 0;
      local_60[5] = 0;
      local_60[4] = 0;
      local_60[3] = 0;
      local_60[0] = a._8_4_;
      local_60[1] = a._12_4_;
      local_60[2] = 0;
      uVar6 = (0x3e - uVar4 & 0x7f) >> 5;
      uVar5 = 0x3e - uVar4 & 0x1f;
      uVar8 = uVar5 ^ 0x1f;
      uVar10 = local_60[uVar6 + 1] >> uVar5 | (local_60[uVar6 + 2] << 1) << uVar8;
      uVar4 = local_60[uVar6] >> uVar5 | (local_60[uVar6 + 1] << 1) << uVar8;
      uVar5 = (local_60[uVar6 + 2] >> uVar5 | (local_60[uVar6 + 3] << 1) << uVar8) & 0xffff;
    }
    else {
      local_60[0xc] = a._8_4_;
      local_60[0xd] = a._12_4_;
      local_60[0xe] = 0;
      local_60[0xf] = 0;
      local_60[0xb] = 0;
      uVar6 = uVar4 + 0x42 & 0x1f;
      local_60[10] = 0;
      uVar9 = uVar6 ^ 0x1f;
      local_60[9] = 0;
      local_60[8] = 0;
      iVar2 = -(uVar4 + 0x42 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_60 + iVar2 + 0x30);
      uVar5 = *(uint *)((int)local_60 + iVar2 + 0x34);
      uVar8 = *(uint *)((int)local_60 + iVar2 + 0x38);
      uVar10 = uVar5 << uVar6 | (uVar4 >> 1) >> uVar9;
      uVar7 = *(int *)((int)local_60 + iVar2 + 0x3c) << uVar6 | (uVar8 >> 1) >> uVar9;
      uVar5 = uVar8 << uVar6 | (uVar5 >> 1) >> uVar9;
      uVar4 = uVar4 << uVar6;
    }
    if (0x7fffffff < (uint)(int)(short)in_stack_00000000) {
      bVar11 = uVar4 == 0;
      uVar4 = -uVar4;
      bVar1 = -uVar10 < (uint)bVar11;
      uVar10 = -(uVar10 + !bVar11);
      uVar6 = -uVar5;
      uVar5 = -(uVar5 + !bVar1);
      uVar7 = -(uVar7 + (bVar1 <= uVar6));
    }
  }
  else {
    uVar7 = (int)(short)in_stack_00000000 >> 0xf;
    uVar5 = ~uVar7;
    uVar7 = uVar7 ^ 0x7fffffff;
    uVar4 = uVar5;
    uVar10 = uVar5;
  }
  *puVar3 = uVar4;
  puVar3[1] = uVar10;
  puVar3[2] = uVar5;
  puVar3[3] = uVar7;
  return;
}

