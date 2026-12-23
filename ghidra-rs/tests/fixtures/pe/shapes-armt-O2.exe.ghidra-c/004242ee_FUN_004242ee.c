
void FUN_004242ee(undefined4 *param_1,int param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  bool bVar5;
  uint local_24 [3];
  
  if (param_2 == 0) {
    uVar3 = 0;
    uVar2 = 0;
  }
  else {
    local_24[2] = 0;
    bVar5 = param_2 < 0;
    local_24[0] = 0;
    local_24[1] = 0;
    if (bVar5) {
      param_2 = -param_2;
    }
    uVar2 = 0x70 - (LZCOUNT(param_2) ^ 0x1fU);
    uVar3 = uVar2 & 0x1f;
    iVar1 = -(uVar2 >> 3 & 0xc);
    uVar4 = *(uint *)((int)local_24 + iVar1 + 4);
    uVar2 = ((*(int *)((int)local_24 + iVar1 + 8) << uVar3 | (uVar4 >> 1) >> (uVar3 ^ 0x1f)) ^
            0x10000) + (LZCOUNT(param_2) ^ 0x1fU) * 0x10000 + 0x3fff0000;
    if (bVar5) {
      uVar2 = uVar2 | 0x80000000;
    }
    uVar3 = uVar4 << uVar3 | (*(uint *)((int)local_24 + iVar1) >> 1) >> (uVar3 ^ 0x1f);
  }
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = uVar3;
  param_1[3] = uVar2;
  return;
}

