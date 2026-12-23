
void FUN_00427112(uint param_1,uint *param_2)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_28 [4];
  
  uVar6 = 0;
  if ((short)param_1 < 0) {
    uVar7 = 0;
    uVar3 = 0;
    uVar2 = 0;
  }
  else {
    uVar7 = 0;
    uVar4 = (param_1 & 0x7fff) >> 10;
    uVar3 = 0;
    uVar2 = 0;
    if (0xe < uVar4) {
      if (uVar4 == 0x1f) {
        uVar6 = 0xffffffff;
        uVar7 = 0xffffffff;
        uVar3 = 0xffffffff;
        uVar2 = 0xffffffff;
      }
      else {
        uVar6 = (param_1 & 0xffff) >> 10;
        if (uVar4 < 0x19) {
          uVar6 = (param_1 & 0x3ff | 0x400) >> (9 - uVar6 & 0xf);
          uVar2 = 0;
        }
        else {
          uVar6 = uVar6 + 0x67;
          local_28[0] = param_1 & 0x3ff | 0x400;
          local_28[3] = 0;
          local_28[1] = 0;
          local_28[2] = 0;
          uVar5 = uVar6 & 0x1f;
          uVar4 = uVar5 ^ 0x1f;
          iVar1 = -(uVar6 >> 3 & 0xc);
          uVar3 = *(uint *)((int)local_28 + iVar1 + 8);
          uVar7 = *(uint *)((int)local_28 + iVar1 + 4);
          uVar2 = (uVar3 >> 1) >> uVar4 | *(int *)((int)local_28 + iVar1 + 0xc) << uVar5;
          uVar6 = *(uint *)((int)local_28 + iVar1) << uVar5;
          uVar3 = (uVar7 >> 1) >> uVar4 | uVar3 << uVar5;
          uVar7 = uVar7 << uVar5 | (*(uint *)((int)local_28 + iVar1) >> 1) >> uVar4;
        }
      }
    }
  }
  *param_2 = uVar6;
  param_2[1] = uVar7;
  param_2[2] = uVar3;
  param_2[3] = uVar2;
  return;
}

