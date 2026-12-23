
void FUN_00424224(int *param_1,undefined4 param_2,uint param_3,uint param_4)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_28 [4];
  
  uVar1 = 0;
  if (param_3 == 0 && param_4 == 0) {
    uVar2 = 0;
    iVar3 = 0;
    uVar4 = 0;
  }
  else {
    local_28[2] = 0;
    local_28[3] = 0;
    uVar1 = (int)param_4 >> 0x1f;
    local_28[0] = (param_3 ^ uVar1) - uVar1;
    local_28[1] = ((param_4 ^ uVar1) - uVar1) - (uint)((param_3 ^ uVar1) < uVar1);
    uVar1 = LZCOUNT(local_28[0]) + 0x20;
    if (local_28[1] != 0) {
      uVar1 = LZCOUNT(local_28[1]);
    }
    uVar2 = 0x70 - (uVar1 ^ 0x3f);
    uVar6 = uVar2 & 0x1f;
    uVar7 = uVar6 ^ 0x1f;
    iVar3 = -(uVar2 >> 3 & 0xc);
    uVar4 = *(uint *)((int)local_28 + iVar3 + 4);
    uVar5 = *(uint *)((int)local_28 + iVar3 + 8);
    uVar2 = ((*(int *)((int)local_28 + iVar3 + 0xc) << uVar6 | (uVar5 >> 1) >> uVar7) ^ 0x10000) +
            (uVar1 ^ 0x3f) * 0x10000 + 0x3fff0000;
    if ((int)param_4 < 0) {
      uVar2 = uVar2 | 0x80000000;
    }
    uVar1 = uVar5 << uVar6 | (uVar4 >> 1) >> uVar7;
    uVar4 = uVar4 << uVar6 | (*(uint *)((int)local_28 + iVar3) >> 1) >> uVar7;
    iVar3 = *(uint *)((int)local_28 + iVar3) << uVar6;
  }
  *param_1 = iVar3;
  param_1[1] = uVar4;
  param_1[2] = uVar1;
  param_1[3] = uVar2;
  return;
}

