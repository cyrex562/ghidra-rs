
void FUN_004298da(uint param_1,int *param_2)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_30 [4];
  
  local_30[0] = param_1 & 0x7fff;
  if ((local_30[0] - 0x400 & 0xffff) >> 0xb < 0xf) {
    uVar3 = local_30[0] * 0x40 + 0x3ff00000;
  }
  else {
    if (local_30[0] < 0x7c00) {
      iVar2 = 0;
      if (local_30[0] == 0) {
        uVar1 = 0;
        uVar7 = 0;
        uVar3 = 0;
      }
      else {
        local_30[1] = 0;
        local_30[2] = 0;
        local_30[3] = 0;
        uVar6 = LZCOUNT(local_30[0] << 0x10) + 0x1bU & 0x1f;
        uVar1 = uVar6 + 0x66;
        uVar5 = uVar1 & 0x1f;
        iVar2 = -(uVar1 >> 3 & 0xc);
        uVar4 = uVar5 ^ 0x1f;
        uVar3 = *(uint *)((int)local_30 + iVar2 + 8);
        uVar1 = *(uint *)((int)local_30 + iVar2 + 4);
        uVar7 = uVar3 << uVar5 | (uVar1 >> 1) >> uVar4;
        uVar1 = uVar1 << uVar5 | (*(uint *)((int)local_30 + iVar2) >> 1) >> uVar4;
        uVar3 = (*(int *)((int)local_30 + iVar2 + 0xc) << uVar5 | (uVar3 >> 1) >> uVar4) ^ 0x10000 |
                (0x3ff1 - uVar6) * 0x10000;
        iVar2 = *(uint *)((int)local_30 + iVar2) << uVar5;
      }
      goto LAB_0042991e;
    }
    uVar3 = local_30[0] << 6 | 0x7fff0000;
  }
  iVar2 = 0;
  uVar1 = 0;
  uVar7 = 0;
LAB_0042991e:
  *param_2 = iVar2;
  param_2[1] = uVar1;
  param_2[2] = uVar7;
  param_2[3] = uVar3 | (param_1 & 0x8000) << 0x10;
  return;
}

