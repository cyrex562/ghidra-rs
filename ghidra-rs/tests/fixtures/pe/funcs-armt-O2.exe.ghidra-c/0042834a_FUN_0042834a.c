
void FUN_0042834a(uint param_1,uint *param_2)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  bool bVar7;
  uint local_30 [5];
  
  uVar3 = (param_1 & 0x7fffffff) >> 0x17;
  if (uVar3 < 0x7f) {
    uVar4 = 0;
    uVar3 = 0;
    local_30[0] = 0;
    uVar6 = 0;
  }
  else if (uVar3 - 0xfe < 0xffffff80 || uVar3 == 0x7e) {
    uVar4 = ~((int)param_1 >> 0x1f);
    uVar3 = (int)param_1 >> 0x1f ^ 0x7fffffff;
    local_30[0] = uVar4;
    uVar6 = uVar4;
  }
  else {
    local_30[0] = param_1 & 0x7fffff | 0x800000;
    if (uVar3 < 0x96) {
      uVar6 = 0;
      uVar3 = 0;
      local_30[0] = local_30[0] >> (0x16 - (param_1 >> 0x17) & 0x1f);
      uVar4 = 0;
    }
    else {
      local_30[1] = 0;
      local_30[2] = 0;
      local_30[3] = 0;
      uVar3 = (param_1 >> 0x17) + 0x6a;
      local_30[0] = uVar3 & 0x1f;
      uVar5 = local_30[0] ^ 0x1f;
      iVar2 = -(uVar3 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_30 + iVar2 + 8);
      uVar6 = *(uint *)((int)local_30 + iVar2 + 4);
      uVar3 = *(int *)((int)local_30 + iVar2 + 0xc) << local_30[0] | (uVar4 >> 1) >> uVar5;
      uVar4 = uVar4 << local_30[0] | (uVar6 >> 1) >> uVar5;
      uVar6 = uVar6 << local_30[0] | (*(uint *)((int)local_30 + iVar2) >> 1) >> uVar5;
      local_30[0] = *(uint *)((int)local_30 + iVar2) << local_30[0];
    }
    if (0x7fffffff < param_1) {
      bVar7 = local_30[0] == 0;
      local_30[0] = -local_30[0];
      bVar1 = -uVar6 < (uint)bVar7;
      uVar6 = -(uint)!bVar7 - uVar6;
      uVar5 = -uVar4;
      uVar4 = -(uint)!bVar1 - uVar4;
      uVar3 = -(uint)(bVar1 <= uVar5) - uVar3;
    }
  }
  *param_2 = local_30[0];
  param_2[1] = uVar6;
  param_2[2] = uVar4;
  param_2[3] = uVar3;
  return;
}

