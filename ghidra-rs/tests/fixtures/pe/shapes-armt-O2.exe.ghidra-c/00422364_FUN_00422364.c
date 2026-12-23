
void FUN_00422364(int *param_1,undefined4 param_2,uint param_3,int param_4)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_30 [5];
  
  uVar1 = 0;
  if (param_3 == 0 && param_4 == 0) {
    iVar5 = 0;
    iVar3 = 0;
    uVar4 = 0;
  }
  else {
    local_30[2] = 0;
    local_30[3] = 0;
    uVar2 = LZCOUNT(param_3) + 0x20;
    local_30[0] = param_3;
    local_30[1] = param_4;
    if (param_4 != 0) {
      uVar2 = LZCOUNT(param_4);
    }
    uVar1 = 0x70 - (uVar2 ^ 0x3f);
    uVar7 = uVar1 & 0x1f;
    iVar3 = -(uVar1 >> 3 & 0xc);
    uVar8 = uVar7 ^ 0x1f;
    uVar6 = *(uint *)((int)local_30 + iVar3 + 8);
    uVar4 = *(uint *)((int)local_30 + iVar3 + 4);
    uVar1 = (uVar4 >> 1) >> uVar8 | uVar6 << uVar7;
    uVar4 = uVar4 << uVar7 | (*(uint *)((int)local_30 + iVar3) >> 1) >> uVar8;
    iVar5 = ((*(int *)((int)local_30 + iVar3 + 0xc) << uVar7 | (uVar6 >> 1) >> uVar8) ^ 0x10000) +
            (uVar2 ^ 0x3f) * 0x10000 + 0x3fff0000;
    iVar3 = *(uint *)((int)local_30 + iVar3) << uVar7;
  }
  *param_1 = iVar3;
  param_1[1] = uVar4;
  param_1[2] = uVar1;
  param_1[3] = iVar5;
  return;
}

