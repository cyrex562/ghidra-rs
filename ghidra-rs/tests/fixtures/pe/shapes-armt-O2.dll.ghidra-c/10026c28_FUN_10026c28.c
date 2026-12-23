
void FUN_10026c28(uint param_1,uint *param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint local_28 [4];
  
  local_28[0] = 0;
  if (-1 < (int)param_1) {
    uVar4 = (param_1 & 0x7fffffff) >> 0x17;
    uVar5 = 0;
    uVar3 = 0;
    uVar2 = 0;
    if (uVar4 < 0x7f) goto LAB_10026ce4;
    if (uVar4 == 0xff) {
      local_28[0] = 0xffffffff;
      uVar5 = 0xffffffff;
      uVar3 = 0xffffffff;
      uVar2 = 0xffffffff;
      goto LAB_10026ce4;
    }
    local_28[0] = param_1 & 0x7fffff | 0x800000;
    if (0x95 < uVar4) {
      uVar2 = (param_1 >> 0x17) + 0x6a;
      local_28[1] = 0;
      local_28[2] = 0;
      local_28[3] = 0;
      local_28[0] = uVar2 & 0x1f;
      uVar5 = local_28[0] ^ 0x1f;
      iVar1 = -(uVar2 >> 3 & 0xc);
      uVar3 = *(uint *)((int)local_28 + iVar1 + 8);
      uVar4 = *(uint *)((int)local_28 + iVar1 + 4);
      uVar2 = (uVar3 >> 1) >> uVar5 | *(int *)((int)local_28 + iVar1 + 0xc) << local_28[0];
      uVar3 = uVar3 << local_28[0] | (uVar4 >> 1) >> uVar5;
      uVar5 = uVar4 << local_28[0] | (*(uint *)((int)local_28 + iVar1) >> 1) >> uVar5;
      local_28[0] = *(uint *)((int)local_28 + iVar1) << local_28[0];
      goto LAB_10026ce4;
    }
    local_28[0] = local_28[0] >> (0x16 - (param_1 >> 0x17) & 0x1f);
  }
  uVar5 = 0;
  uVar3 = 0;
  uVar2 = 0;
LAB_10026ce4:
  *param_2 = local_28[0];
  param_2[1] = uVar5;
  param_2[2] = uVar3;
  param_2[3] = uVar2;
  return;
}

