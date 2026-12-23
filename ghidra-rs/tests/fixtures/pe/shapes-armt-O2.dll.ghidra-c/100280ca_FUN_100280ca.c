
void FUN_100280ca(uint *param_1,undefined4 param_2,uint param_3,undefined4 param_4,uint param_5)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  uint local_60 [16];
  
  uVar6 = param_5 & 0x7fff;
  if (uVar6 < 0x3fff) {
    uVar6 = 0;
    uVar8 = 0;
    uVar4 = 0;
    uVar5 = 0;
  }
  else if (uVar6 < 0x407e) {
    if (uVar6 < 0x403e) {
      uVar8 = 0;
      local_60[0] = param_3;
      local_60[1] = param_4;
      local_60[2] = 0;
      uVar3 = (0x3e - uVar6 & 0x7f) >> 5;
      local_60[7] = 0;
      uVar6 = 0x3e - uVar6 & 0x1f;
      local_60[5] = 0;
      local_60[6] = 0;
      local_60[3] = 0;
      local_60[4] = 0;
      uVar7 = uVar6 ^ 0x1f;
      uVar4 = local_60[uVar3] >> uVar6 | (local_60[uVar3 + 1] << 1) << uVar7;
      uVar5 = (local_60[uVar3 + 2] << 1) << uVar7 | local_60[uVar3 + 1] >> uVar6;
      uVar6 = (local_60[uVar3 + 2] >> uVar6 | (local_60[uVar3 + 3] << 1) << uVar7) & 0xffff;
    }
    else {
      local_60[0xc] = param_3;
      local_60[0xd] = param_4;
      local_60[0xe] = 0;
      local_60[0xf] = 0;
      local_60[10] = 0;
      local_60[0xb] = 0;
      local_60[8] = 0;
      local_60[9] = 0;
      uVar7 = uVar6 + 0x42 & 0x1f;
      iVar2 = -(uVar6 + 0x42 >> 3 & 0xc);
      uVar6 = *(uint *)((int)local_60 + iVar2 + 0x38);
      uVar4 = *(uint *)((int)local_60 + iVar2 + 0x30);
      uVar3 = *(uint *)((int)local_60 + iVar2 + 0x34);
      uVar5 = uVar7 ^ 0x1f;
      uVar8 = *(int *)((int)local_60 + iVar2 + 0x3c) << uVar7 | (uVar6 >> 1) >> uVar5;
      uVar6 = uVar6 << uVar7 | (uVar3 >> 1) >> uVar5;
      uVar5 = uVar3 << uVar7 | (uVar4 >> 1) >> uVar5;
      uVar4 = uVar4 << uVar7;
    }
    if (0x7fffffff < (uint)(int)(short)param_5) {
      bVar9 = uVar4 == 0;
      uVar4 = -uVar4;
      bVar1 = -uVar5 < (uint)bVar9;
      uVar5 = -(uint)!bVar9 - uVar5;
      uVar3 = -uVar6;
      uVar6 = -(uint)!bVar1 - uVar6;
      uVar8 = -(uint)(bVar1 <= uVar3) - uVar8;
    }
  }
  else {
    uVar6 = (int)(short)param_5 >> 0xf;
    uVar8 = uVar6 ^ 0x7fffffff;
    uVar6 = ~uVar6;
    uVar4 = uVar6;
    uVar5 = uVar6;
  }
  *param_1 = uVar4;
  param_1[1] = uVar5;
  param_1[2] = uVar6;
  param_1[3] = uVar8;
  return;
}

