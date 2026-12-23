
void FUN_10025e18(uint *param_1,undefined4 param_2,uint param_3,undefined4 param_4,
                 undefined4 param_5,uint param_6)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_58 [4];
  undefined4 uStack_48;
  undefined4 local_44;
  undefined4 uStack_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 local_30;
  undefined4 uStack_2c;
  uint local_28 [4];
  
  uVar7 = 0;
  if ((int)param_6 < 0) {
    uVar2 = 0;
    uVar8 = 0;
    uVar4 = 0;
  }
  else {
    uVar5 = (param_6 & 0x7fffffff) >> 0x10;
    uVar2 = 0;
    uVar8 = 0;
    uVar4 = 0;
    if (0x3ffe < uVar5) {
      if (uVar5 - 0x407f < 0xffffff80) {
        uVar7 = 0xffffffff;
        uVar2 = 0xffffffff;
        uVar8 = 0xffffffff;
        uVar4 = 0xffffffff;
      }
      else {
        local_28[3] = param_6 & 0xffff | 0x10000;
        if (uVar5 < 0x406f) {
          local_58[0] = param_3;
          local_58[1] = param_4;
          local_58[2] = param_5;
          local_58[3] = local_28[3];
          uStack_48 = 0;
          uVar4 = 0x6f - (param_6 >> 0x10);
          local_3c = 0;
          uVar5 = (uVar4 & 0x7f) >> 5;
          local_44 = 0;
          uStack_40 = 0;
          uVar4 = uVar4 & 0x1f;
          uVar7 = uVar4 ^ 0x1f;
          uVar8 = local_58[uVar5 + 2] >> uVar4 | (local_58[uVar5 + 3] << 1) << uVar7;
          uVar2 = (local_58[uVar5 + 2] << 1) << uVar7 | local_58[uVar5 + 1] >> uVar4;
          uVar7 = local_58[uVar5] >> uVar4 | (local_58[uVar5 + 1] << 1) << uVar7;
          uVar4 = local_58[uVar5 + 3] >> uVar4;
        }
        else {
          local_28[0] = param_3;
          uVar7 = (param_6 >> 0x10) + 0x11;
          local_28[1] = param_4;
          local_28[2] = param_5;
          local_30 = 0;
          uStack_2c = 0;
          local_38 = 0;
          uStack_34 = 0;
          uVar2 = uVar7 & 0x1f;
          iVar1 = -(uVar7 >> 3 & 0xc);
          uVar3 = uVar2 ^ 0x1f;
          uVar5 = *(uint *)((int)local_58 + iVar1 + 0x30);
          uVar6 = *(uint *)((int)local_58 + iVar1 + 0x34);
          uVar8 = *(uint *)((int)local_58 + iVar1 + 0x38);
          uVar7 = uVar5 << uVar2;
          uVar4 = (uVar8 >> 1) >> uVar3 | *(int *)((int)local_58 + iVar1 + 0x3c) << uVar2;
          uVar8 = uVar8 << uVar2 | (uVar6 >> 1) >> uVar3;
          uVar2 = uVar6 << uVar2 | (uVar5 >> 1) >> uVar3;
        }
      }
    }
  }
  *param_1 = uVar7;
  param_1[1] = uVar2;
  param_1[2] = uVar8;
  param_1[3] = uVar4;
  return;
}

