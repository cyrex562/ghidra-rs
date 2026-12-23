
uint FUN_004289c8(uint param_1,uint param_2,int param_3,uint param_4)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_60 [4];
  undefined4 uStack_50;
  undefined4 local_4c;
  undefined4 uStack_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 uStack_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  uint local_30 [4];
  
  uVar4 = param_4 & 0x7fffffff;
  if (uVar4 + 0xc3ff0000 < uVar4 + 0xbc010000) {
    uVar7 = param_2 >> 0x1c | param_3 << 4;
    uVar4 = param_2 & 0xfffffff;
    if (uVar4 < 0x8000000 || 0x8000000 - uVar4 < (uint)(param_1 == 0)) {
      if (param_1 == 0 && uVar4 == 0x8000000) {
        uVar7 = uVar7 + (param_2 >> 0x1c & 1);
      }
    }
    else {
      uVar7 = uVar7 + 1;
    }
  }
  else if (uVar4 < 0x7fff0000 ||
           0x7fff0000 - uVar4 < (uint)((uint)-param_3 < (uint)(-param_2 < (uint)(param_1 == 0)))) {
    if (uVar4 < 0x43ff0000) {
      uVar8 = 0x3c01 - (uVar4 >> 0x10);
      uVar7 = 0;
      if (uVar8 < 0x71) {
        uVar7 = (uVar4 >> 0x10) - 1;
        local_30[0] = param_1;
        local_30[1] = param_2;
        local_30[2] = param_3;
        local_30[3] = param_4 & 0xffff | 0x10000;
        local_38 = 0;
        uStack_34 = 0;
        local_40 = 0;
        uStack_3c = 0;
        iVar3 = -(uVar7 >> 3 & 0xc);
        uVar5 = *(uint *)((int)local_60 + iVar3 + 0x34);
        local_60[0] = param_1;
        local_60[1] = param_2;
        local_60[2] = param_3;
        local_60[3] = local_30[3];
        uStack_50 = 0;
        uVar4 = *(uint *)((int)local_60 + iVar3 + 0x38) | *(uint *)((int)local_60 + iVar3 + 0x30);
        uVar7 = uVar7 & 0x1f;
        uVar6 = (uVar8 & 0x7f) >> 5;
        local_44 = 0;
        local_4c = 0;
        uStack_48 = 0;
        bVar1 = (uVar5 | *(uint *)((int)local_60 + iVar3 + 0x3c) | uVar4) << uVar7 != 0;
        bVar2 = ((uVar5 | uVar4) >> 1) >> (uVar7 ^ 0x1f) != 0;
        uVar8 = uVar8 & 0x1f;
        uVar7 = uVar8 ^ 0x1f;
        iVar3 = (local_60[uVar6 + 1] << 1) << uVar7;
        uVar4 = local_60[uVar6 + 1] >> uVar8 | (local_60[uVar6 + 2] << 1) << uVar7;
        uVar5 = uVar4 >> 0x1c;
        uVar7 = uVar5 | ((local_60[uVar6 + 3] << 1) << uVar7 | local_60[uVar6 + 2] >> uVar8) << 4;
        uVar4 = uVar4 & 0xfffffff;
        if (uVar4 < 0x8000001 &&
            (uint)((bVar1 || bVar2) || (local_60[uVar6] >> uVar8 != 0 || iVar3 != 0)) <=
            uVar4 + 0xf8000000) {
          if (((!bVar1 && !bVar2) && (local_60[uVar6] >> uVar8 == 0 && iVar3 == 0)) &&
              uVar4 == 0x8000000) {
            uVar7 = uVar7 + (uVar5 & 1);
          }
        }
        else {
          uVar7 = uVar7 + 1;
        }
      }
    }
    else {
      uVar7 = 0;
    }
  }
  else {
    uVar7 = param_2 >> 0x1c | param_3 << 4;
  }
  return uVar7;
}

