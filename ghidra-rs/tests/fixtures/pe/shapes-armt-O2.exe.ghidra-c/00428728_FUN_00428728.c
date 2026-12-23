
void FUN_00428728(uint param_1,uint param_2,uint *param_3)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  bool bVar8;
  uint local_30 [5];
  
  uVar3 = (param_2 & 0x7fffffff) >> 0x14;
  if (uVar3 < 0x3ff) {
    uVar3 = 0;
    uVar6 = 0;
    local_30[1] = 0;
    uVar7 = 0;
  }
  else if (uVar3 - 0x47e < 0xffffff80 || uVar3 == 0x3fe) {
    uVar6 = (int)param_2 >> 0x1f ^ 0x7fffffff;
    uVar3 = ~((int)param_2 >> 0x1f);
    local_30[1] = uVar3;
    uVar7 = uVar3;
  }
  else {
    local_30[1] = param_2 & 0xfffff | 0x100000;
    if (uVar3 < 0x433) {
      uVar5 = 0x33 - (param_2 >> 0x14) & 0x3f;
      uVar4 = uVar5 - 0x20;
      uVar7 = 0;
      uVar3 = local_30[1] << (0x20 - uVar5 & 0xff) | param_1 >> uVar5;
      uVar6 = 0;
      if (-1 < (int)uVar4) {
        uVar3 = local_30[1] >> (uVar4 & 0xff);
      }
      local_30[1] = local_30[1] >> uVar5;
      if (-1 < (int)uVar4) {
        local_30[1] = 0;
      }
    }
    else {
      local_30[2] = 0;
      local_30[3] = 0;
      uVar6 = (param_2 >> 0x14) + 0x4d;
      local_30[0] = param_1;
      uVar3 = uVar6 & 0x1f;
      iVar2 = -(uVar6 >> 3 & 0xc);
      uVar5 = uVar3 ^ 0x1f;
      uVar7 = *(uint *)((int)local_30 + iVar2 + 8);
      uVar4 = *(uint *)((int)local_30 + iVar2 + 4);
      uVar6 = *(int *)((int)local_30 + iVar2 + 0xc) << uVar3 | (uVar7 >> 1) >> uVar5;
      uVar7 = uVar7 << uVar3 | (uVar4 >> 1) >> uVar5;
      local_30[1] = uVar4 << uVar3 | (*(uint *)((int)local_30 + iVar2) >> 1) >> uVar5;
      uVar3 = *(uint *)((int)local_30 + iVar2) << uVar3;
    }
    if (0x7fffffff < param_2) {
      bVar8 = uVar3 == 0;
      uVar3 = -uVar3;
      bVar1 = -local_30[1] < (uint)bVar8;
      local_30[1] = -(uint)!bVar8 - local_30[1];
      uVar4 = -uVar7;
      uVar7 = -(uint)!bVar1 - uVar7;
      uVar6 = -(uint)(bVar1 <= uVar4) - uVar6;
    }
  }
  *param_3 = uVar3;
  param_3[1] = local_30[1];
  param_3[2] = uVar7;
  param_3[3] = uVar6;
  return;
}

