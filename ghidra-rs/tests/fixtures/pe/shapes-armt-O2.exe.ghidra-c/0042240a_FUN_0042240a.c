
void FUN_0042240a(undefined4 *param_1,int param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint auStack_24 [3];
  
  if (param_2 == 0) {
    uVar1 = 0;
    iVar2 = 0;
  }
  else {
    auStack_24[0] = 0;
    uVar1 = 0x70 - (LZCOUNT(param_2) ^ 0x1fU);
    auStack_24[1] = 0;
    auStack_24[2] = 0;
    uVar4 = uVar1 & 0x1f;
    iVar2 = -(uVar1 >> 3 & 0xc);
    uVar3 = *(uint *)((int)auStack_24 + iVar2 + 4);
    uVar1 = uVar3 << uVar4 | (*(uint *)((int)auStack_24 + iVar2) >> 1) >> (uVar4 ^ 0x1f);
    iVar2 = ((*(int *)((int)auStack_24 + iVar2 + 8) << uVar4 | (uVar3 >> 1) >> (uVar4 ^ 0x1f)) ^
            0x10000) + (LZCOUNT(param_2) ^ 0x1fU) * 0x10000 + 0x3fff0000;
  }
  *param_1 = 0;
  param_1[1] = 0;
  param_1[2] = uVar1;
  param_1[3] = iVar2;
  return;
}

