
void FUN_004266b8(uint *param_1,undefined4 param_2,uint param_3,undefined4 param_4,uint param_5)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_60 [17];
  
  uVar7 = 0;
  if ((short)param_5 < 0) {
    uVar4 = 0;
    uVar5 = 0;
    uVar8 = 0;
  }
  else {
    uVar2 = param_5 & 0x7fff;
    uVar4 = 0;
    uVar5 = 0;
    uVar8 = 0;
    if (0x3ffe < uVar2) {
      if (uVar2 < 0x407f) {
        if (uVar2 < 0x403e) {
          local_60[0] = param_3;
          local_60[1] = param_4;
          local_60[2] = 0;
          uVar3 = (0x3e - uVar2 & 0x7f) >> 5;
          local_60[7] = 0;
          local_60[5] = 0;
          local_60[6] = 0;
          uVar5 = 0x3e - uVar2 & 0x1f;
          local_60[3] = 0;
          local_60[4] = 0;
          uVar2 = uVar5 ^ 0x1f;
          uVar7 = local_60[uVar3] >> uVar5 | (local_60[uVar3 + 1] << 1) << uVar2;
          uVar4 = (local_60[uVar3 + 2] << 1) << uVar2 | local_60[uVar3 + 1] >> uVar5;
          uVar5 = (local_60[uVar3 + 2] >> uVar5 | (local_60[uVar3 + 3] << 1) << uVar2) & 0xffff;
        }
        else {
          local_60[0xc] = param_3;
          local_60[0xd] = param_4;
          local_60[0xe] = 0;
          local_60[0xf] = 0;
          local_60[10] = 0;
          local_60[0xb] = 0;
          iVar1 = -(uVar2 + 0x42 >> 3 & 0xc);
          local_60[8] = 0;
          local_60[9] = 0;
          uVar4 = uVar2 + 0x42 & 0x1f;
          uVar2 = *(uint *)((int)local_60 + iVar1 + 0x30);
          uVar6 = *(uint *)((int)local_60 + iVar1 + 0x34);
          uVar3 = uVar4 ^ 0x1f;
          uVar5 = *(uint *)((int)local_60 + iVar1 + 0x38);
          uVar7 = uVar2 << uVar4;
          uVar8 = *(int *)((int)local_60 + iVar1 + 0x3c) << uVar4 | (uVar5 >> 1) >> uVar3;
          uVar5 = uVar5 << uVar4 | (uVar6 >> 1) >> uVar3;
          uVar4 = uVar6 << uVar4 | (uVar2 >> 1) >> uVar3;
        }
      }
      else {
        uVar7 = 0xffffffff;
        uVar4 = 0xffffffff;
        uVar5 = 0xffffffff;
        uVar8 = 0xffffffff;
      }
    }
  }
  *param_1 = uVar7;
  param_1[1] = uVar4;
  param_1[2] = uVar5;
  param_1[3] = uVar8;
  return;
}

