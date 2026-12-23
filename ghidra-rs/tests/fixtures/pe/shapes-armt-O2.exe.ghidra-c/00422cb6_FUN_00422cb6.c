
void FUN_00422cb6(int *param_1,undefined4 param_2,uint param_3,int param_4)

{
  int iVar1;
  short sVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint local_28 [4];
  
  sVar2 = 0;
  if (param_3 == 0 && param_4 == 0) {
    iVar5 = 0;
    uVar3 = 0;
  }
  else {
    local_28[2] = 0;
    local_28[3] = 0;
    uVar3 = LZCOUNT(param_3) + 0x20;
    local_28[0] = param_3;
    local_28[1] = param_4;
    if (param_4 != 0) {
      uVar3 = LZCOUNT(param_4);
    }
    iVar1 = -(uVar3 >> 3 & 0xc);
    uVar6 = *(uint *)((int)local_28 + iVar1 + 4);
    uVar4 = uVar3 & 0x1f;
    iVar5 = *(uint *)((int)local_28 + iVar1) << uVar4;
    sVar2 = ((ushort)uVar3 ^ 0x3f) +
            ((ushort)((uVar6 >> 1) >> (uVar4 ^ 0x1f)) |
            (ushort)(*(int *)((int)local_28 + iVar1 + 8) << uVar4)) + 0x3fff;
    uVar3 = uVar6 << uVar4 | (*(uint *)((int)local_28 + iVar1) >> 1) >> (uVar4 ^ 0x1f) | 0x80000000;
  }
  *(short *)(param_1 + 2) = sVar2;
  *param_1 = iVar5;
  param_1[1] = uVar3;
  return;
}

