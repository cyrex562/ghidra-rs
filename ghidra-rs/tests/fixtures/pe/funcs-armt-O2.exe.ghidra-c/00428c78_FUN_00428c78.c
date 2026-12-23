
uint FUN_00428c78(uint param_1,int param_2,uint param_3,uint param_4)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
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
  
  uVar5 = param_4 & 0x7fffffff;
  if (uVar5 + 0xc07f0000 < uVar5 + 0xbf810000) {
    uVar6 = param_3 >> 0x19 | param_4 << 7;
    uVar5 = param_3 & 0x1ffffff;
    if (uVar5 < 0x1000000 || 0x1000000 - uVar5 < (uint)((uint)-param_2 < (uint)(param_1 == 0))) {
      uVar6 = uVar6 + 0x40000000;
      if ((param_1 == 0 && uVar5 == 0x1000000) && param_2 == 0) {
        uVar6 = uVar6 + (param_3 >> 0x19 & 1);
      }
    }
    else {
      uVar6 = uVar6 + 0x40000001;
    }
  }
  else if (uVar5 < 0x7fff0000 ||
           0x7fff0000 - uVar5 < (uint)(-param_3 < (uint)((uint)-param_2 < (uint)(param_1 == 0)))) {
    if (uVar5 < 0x407f0000) {
      uVar9 = 0x3f81 - (uVar5 >> 0x10);
      uVar6 = 0;
      if (uVar9 < 0x71) {
        uVar6 = (uVar5 >> 0x10) - 1;
        local_30[0] = param_1;
        local_30[1] = param_2;
        local_30[2] = param_3;
        local_30[3] = param_4 & 0xffff | 0x10000;
        local_38 = 0;
        uStack_34 = 0;
        local_40 = 0;
        uStack_3c = 0;
        iVar3 = -(uVar6 >> 3 & 0xc);
        uVar8 = *(uint *)((int)local_60 + iVar3 + 0x34);
        local_60[0] = param_1;
        local_60[1] = param_2;
        local_60[2] = param_3;
        local_60[3] = local_30[3];
        uStack_50 = 0;
        uVar5 = *(uint *)((int)local_60 + iVar3 + 0x38) | *(uint *)((int)local_60 + iVar3 + 0x30);
        uVar6 = uVar6 & 0x1f;
        uVar4 = (uVar9 & 0x7f) >> 5;
        local_44 = 0;
        local_4c = 0;
        uStack_48 = 0;
        uVar9 = uVar9 & 0x1f;
        uVar7 = uVar9 ^ 0x1f;
        bVar1 = (uVar8 | *(uint *)((int)local_60 + iVar3 + 0x3c) | uVar5) << uVar6 == 0;
        bVar2 = ((uVar8 | uVar5) >> 1) >> (uVar6 ^ 0x1f) == 0;
        iVar3 = (local_60[uVar4 + 1] << 1) << uVar7;
        uVar8 = local_60[uVar4 + 2] >> uVar9 | (local_60[uVar4 + 3] << 1) << uVar7;
        uVar5 = uVar8 >> 0x19;
        uVar6 = uVar5 | (local_60[uVar4 + 3] >> uVar9) << 7;
        uVar8 = uVar8 & 0x1ffffff;
        uVar7 = local_60[uVar4 + 1] >> uVar9 | (local_60[uVar4 + 2] << 1) << uVar7;
        if (uVar8 < 0x1000000 ||
            0x1000000 - uVar8 <
            (uint)(-uVar7 < (uint)((iVar3 == 0 && local_60[uVar4] >> uVar9 == 0) && (bVar1 && bVar2)
                                  ))) {
          if ((((iVar3 == 0 && local_60[uVar4] >> uVar9 == 0) && (bVar1 && bVar2)) &&
              uVar8 == 0x1000000) && uVar7 == 0) {
            uVar6 = (uVar5 & 1) + uVar6;
          }
        }
        else {
          uVar6 = uVar6 + 1;
        }
      }
    }
    else {
      uVar6 = 0x7f800000;
    }
  }
  else {
    uVar6 = param_3 >> 0x19 | (param_4 & 0x7fff) << 7 | 0x7fc00000;
  }
  return param_4 & 0x80000000 | uVar6;
}

