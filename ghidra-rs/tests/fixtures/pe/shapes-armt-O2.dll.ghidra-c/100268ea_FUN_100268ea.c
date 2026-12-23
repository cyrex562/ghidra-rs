
void FUN_100268ea(uint param_1,uint param_2,uint *param_3)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_28 [4];
  
  uVar7 = 0;
  if ((int)param_2 < 0) {
    local_28[1] = 0;
    uVar2 = 0;
    uVar4 = 0;
  }
  else {
    uVar5 = (param_2 & 0x7fffffff) >> 0x14;
    local_28[1] = 0;
    uVar2 = 0;
    uVar4 = 0;
    if (0x3fe < uVar5) {
      if (uVar5 - 0x47f < 0xffffff80) {
        uVar7 = 0xffffffff;
        local_28[1] = 0xffffffff;
        uVar2 = 0xffffffff;
        uVar4 = 0xffffffff;
      }
      else {
        local_28[1] = param_2 & 0xfffff | 0x100000;
        if (uVar5 < 0x433) {
          uVar2 = 0x33 - (param_2 >> 0x14) & 0x3f;
          uVar7 = param_1 >> uVar2 | local_28[1] << (0x20 - uVar2 & 0xff);
          uVar5 = uVar2 - 0x20;
          if (-1 < (int)uVar5) {
            uVar7 = local_28[1] >> (uVar5 & 0xff);
          }
          local_28[1] = local_28[1] >> uVar2;
          uVar2 = 0;
          if (-1 < (int)uVar5) {
            local_28[1] = 0;
          }
        }
        else {
          uVar5 = (param_2 >> 0x14) + 0x4d;
          local_28[0] = param_1;
          local_28[2] = 0;
          local_28[3] = 0;
          iVar1 = -(uVar5 >> 3 & 0xc);
          uVar7 = *(uint *)((int)local_28 + iVar1 + 8);
          uVar3 = *(uint *)((int)local_28 + iVar1 + 4);
          uVar5 = uVar5 & 0x1f;
          uVar6 = uVar5 ^ 0x1f;
          uVar4 = *(int *)((int)local_28 + iVar1 + 0xc) << uVar5 | (uVar7 >> 1) >> uVar6;
          uVar2 = uVar7 << uVar5 | (uVar3 >> 1) >> uVar6;
          uVar7 = *(uint *)((int)local_28 + iVar1) << uVar5;
          local_28[1] = uVar3 << uVar5 | (*(uint *)((int)local_28 + iVar1) >> 1) >> uVar6;
        }
      }
    }
  }
  *param_3 = uVar7;
  param_3[1] = local_28[1];
  param_3[2] = uVar2;
  param_3[3] = uVar4;
  return;
}

