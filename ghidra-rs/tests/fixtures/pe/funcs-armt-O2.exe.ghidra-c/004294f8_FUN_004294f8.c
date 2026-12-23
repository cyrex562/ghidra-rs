
void FUN_004294f8(uint param_1,uint param_2,int *param_3)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_30 [4];
  
  local_30[1] = param_2 & 0x7fffffff;
  if (local_30[1] - 0x100000 < 0x7fe00000) {
    uVar3 = (local_30[1] >> 4) + 0x3c000000;
  }
  else {
    if (local_30[1] < 0x7ff00000) {
      iVar2 = 0;
      if (param_1 == 0 && local_30[1] == 0) {
        uVar4 = 0;
        uVar7 = 0;
        uVar3 = 0;
      }
      else {
        local_30[2] = 0;
        local_30[3] = 0;
        iVar2 = LZCOUNT(param_1) + 0x20;
        local_30[0] = param_1;
        if (local_30[1] != 0) {
          iVar2 = LZCOUNT(local_30[1]);
        }
        iVar1 = -(iVar2 + 0x31U >> 3 & 0xc);
        uVar6 = iVar2 + 0x31U & 0x1f;
        uVar5 = *(uint *)((int)local_30 + iVar1 + 8);
        uVar3 = uVar6 ^ 0x1f;
        uVar4 = *(uint *)((int)local_30 + iVar1 + 4);
        uVar7 = uVar5 << uVar6 | (uVar4 >> 1) >> uVar3;
        uVar4 = uVar4 << uVar6 | (*(uint *)((int)local_30 + iVar1) >> 1) >> uVar3;
        uVar3 = ((uVar5 >> 1) >> uVar3 | *(int *)((int)local_30 + iVar1 + 0xc) << uVar6) ^ 0x10000 |
                (0x3c01 - (iVar2 + 0x75U & 0x7f)) * 0x10000;
        iVar2 = *(uint *)((int)local_30 + iVar1) << uVar6;
      }
      goto LAB_00429542;
    }
    uVar3 = local_30[1] >> 4 | 0x7fff0000;
  }
  uVar7 = param_1 >> 4 | param_2 << 0x1c;
  uVar4 = param_1 << 0x1c;
  iVar2 = 0;
LAB_00429542:
  *param_3 = iVar2;
  param_3[1] = uVar4;
  param_3[2] = uVar7;
  param_3[3] = uVar3 | param_2 & 0x80000000;
  return;
}

