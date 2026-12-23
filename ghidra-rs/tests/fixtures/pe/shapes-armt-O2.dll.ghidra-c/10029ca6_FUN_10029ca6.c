
void FUN_10029ca6(uint param_1,int *param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_30 [4];
  
  local_30[0] = param_1 & 0x7fffffff;
  if (local_30[0] - 0x800000 >> 0x18 < 0x7f) {
    uVar1 = (local_30[0] >> 7) + 0x3f800000;
  }
  else {
    if (local_30[0] < 0x7f800000) {
      iVar2 = 0;
      if (local_30[0] == 0) {
        uVar3 = 0;
        uVar6 = 0;
        uVar1 = 0;
      }
      else {
        local_30[1] = 0;
        local_30[2] = 0;
        local_30[3] = 0;
        uVar5 = LZCOUNT(local_30[0]) + 0x38U & 0x3f;
        uVar7 = uVar5 + 0x59;
        iVar2 = -(uVar7 >> 3 & 0xc);
        uVar7 = uVar7 & 0x1f;
        uVar4 = *(uint *)((int)local_30 + iVar2 + 8);
        uVar3 = *(uint *)((int)local_30 + iVar2 + 4);
        uVar1 = uVar7 ^ 0x1f;
        uVar6 = uVar4 << uVar7 | (uVar3 >> 1) >> uVar1;
        uVar3 = (*(uint *)((int)local_30 + iVar2) >> 1) >> uVar1 | uVar3 << uVar7;
        uVar1 = (*(int *)((int)local_30 + iVar2 + 0xc) << uVar7 | (uVar4 >> 1) >> uVar1) ^ 0x10000 |
                (0x3f81 - uVar5) * 0x10000;
        iVar2 = *(uint *)((int)local_30 + iVar2) << uVar7;
      }
      goto LAB_10029ce4;
    }
    uVar1 = local_30[0] >> 7 | 0x7fff0000;
  }
  uVar6 = param_1 << 0x19;
  iVar2 = 0;
  uVar3 = 0;
LAB_10029ce4:
  *param_2 = iVar2;
  param_2[1] = uVar3;
  param_2[2] = uVar6;
  param_2[3] = uVar1 | param_1 & 0x80000000;
  return;
}

