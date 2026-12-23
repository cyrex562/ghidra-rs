
void FUN_00427a34(uint *param_1,undefined4 param_2,uint param_3,undefined4 param_4,
                 undefined4 param_5,uint param_6)

{
  bool bVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  bool bVar10;
  uint local_58 [4];
  undefined4 uStack_48;
  undefined4 local_44;
  undefined4 uStack_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  uint local_28 [4];
  
  uVar6 = (param_6 & 0x7fffffff) >> 0x10;
  if (uVar6 < 0x3fff) {
    uVar3 = 0;
    uVar9 = 0;
    uVar5 = 0;
    uVar6 = 0;
  }
  else if (uVar6 - 0x407e < 0xffffff80 || uVar6 == 0x3ffe) {
    uVar3 = ~((int)param_6 >> 0x1f);
    uVar9 = (int)param_6 >> 0x1f ^ 0x7fffffff;
    uVar5 = uVar3;
    uVar6 = uVar3;
  }
  else {
    local_28[3] = param_6 & 0xffff | 0x10000;
    if (uVar6 < 0x406f) {
      local_58[0] = param_3;
      local_58[1] = param_4;
      local_58[2] = param_5;
      local_58[3] = local_28[3];
      uStack_48 = 0;
      uVar6 = 0x6f - (param_6 >> 0x10);
      local_3c = 0;
      uVar4 = (uVar6 & 0x7f) >> 5;
      local_44 = 0;
      uStack_40 = 0;
      uVar6 = uVar6 & 0x1f;
      uVar8 = uVar6 ^ 0x1f;
      uVar9 = local_58[uVar4 + 3] >> uVar6;
      uVar3 = (local_58[uVar4 + 3] << 1) << uVar8 | local_58[uVar4 + 2] >> uVar6;
      uVar5 = local_58[uVar4 + 1] >> uVar6 | (local_58[uVar4 + 2] << 1) << uVar8;
      uVar6 = local_58[uVar4] >> uVar6 | (local_58[uVar4 + 1] << 1) << uVar8;
    }
    else {
      local_28[0] = param_3;
      uVar6 = (param_6 >> 0x10) + 0x11;
      local_28[1] = param_4;
      local_28[2] = param_5;
      local_30 = 0;
      uStack_2c = 0;
      local_38 = 0;
      uStack_34 = 0;
      uVar7 = uVar6 & 0x1f;
      iVar2 = -(uVar6 >> 3 & 0xc);
      uVar4 = *(uint *)((int)local_58 + iVar2 + 0x30);
      uVar8 = *(uint *)((int)local_58 + iVar2 + 0x34);
      uVar6 = *(uint *)((int)local_58 + iVar2 + 0x38);
      uVar5 = uVar7 ^ 0x1f;
      uVar9 = *(int *)((int)local_58 + iVar2 + 0x3c) << uVar7 | (uVar6 >> 1) >> uVar5;
      uVar3 = uVar6 << uVar7 | (uVar8 >> 1) >> uVar5;
      uVar6 = uVar4 << uVar7;
      uVar5 = (uVar4 >> 1) >> uVar5 | uVar8 << uVar7;
    }
    if (0x7fffffff < param_6) {
      bVar10 = uVar6 == 0;
      uVar6 = -uVar6;
      bVar1 = -uVar5 < (uint)bVar10;
      uVar5 = -(uint)!bVar10 - uVar5;
      uVar4 = -uVar3;
      uVar3 = -(uint)!bVar1 - uVar3;
      uVar9 = -(uint)(bVar1 <= uVar4) - uVar9;
    }
  }
  *param_1 = uVar6;
  param_1[1] = uVar5;
  param_1[2] = uVar3;
  param_1[3] = uVar9;
  return;
}

