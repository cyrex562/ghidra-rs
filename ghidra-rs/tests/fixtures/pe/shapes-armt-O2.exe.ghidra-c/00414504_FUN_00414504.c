
/* WARNING: Removing unreachable block (ram,0x0041489a) */

void FUN_00414504(uint *param_1,undefined4 param_2,uint param_3,uint param_4,uint param_5,
                 uint param_6,uint param_7,uint param_8,uint param_9,uint param_10)

{
  int iVar1;
  int *piVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  bool bVar11;
  uint local_74;
  uint local_68;
  uint local_64;
  uint local_60;
  uint local_5c;
  uint local_58;
  uint uStack_54;
  uint local_50;
  uint uStack_4c;
  uint local_48;
  uint local_44;
  uint uStack_40;
  uint local_3c;
  uint local_38;
  uint local_34;
  uint local_30;
  uint local_2c;
  
  uVar5 = param_10 & 0x7fffffff;
  bVar11 = (uint)(-param_9 < (uint)(-param_8 < (uint)(param_7 == 0))) <= 0x7fff0000 - uVar5;
  if (0x7ffeffff < uVar5 && bVar11) {
    piVar2 = &DAT_00433a28;
  }
  else if ((param_7 == 0 && param_9 == 0) && (param_8 == 0 && uVar5 == 0)) {
    piVar2 = &DAT_00433a30;
  }
  else {
    piVar2 = &DAT_00433a40;
    if ((int)param_10 < 0) {
      piVar2 = &DAT_00433a38;
    }
  }
  uVar3 = (uint)(*piVar2 == 0) & piVar2[1];
  if ((0x7ffeffff < uVar5 && bVar11 || uVar3 != 0) ||
     (uVar10 = (param_6 & 0x7fffffff) >> 0x10, uVar10 == 0x7fff)) {
    FUN_0041f15c((undefined8 *)&local_58,uVar3,param_3,param_4,param_5,param_6,param_7,param_8,
                 param_9,param_10);
    FUN_0041f15c((undefined8 *)&local_48,param_7,param_3,param_4,param_5,param_6,param_7,param_8,
                 param_9,param_10);
    FUN_0041d818(&local_38,local_44,local_58,uStack_54,local_50,uStack_4c,local_48,local_44,
                 uStack_40,local_3c);
  }
  else {
    local_74 = param_6 & 0x7fffffff;
    local_60 = param_3;
    local_5c = param_4;
    if ((local_74 < 0x7fff0000 ||
         0x7fff0000 - local_74 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) &&
       (uVar5 < 0x7fff0000 ||
        0x7fff0000 - uVar5 < (uint)(-param_9 < (uint)(-param_8 < (uint)(param_7 == 0))))) {
      piVar2 = &DAT_00433a30;
      if (((param_3 != 0 || param_7 != 0) || (param_9 != 0 || param_5 != 0)) ||
          ((param_4 != 0 || param_8 != 0) || (uVar5 != 0 || local_74 != 0))) {
        if (uVar5 <= local_74 &&
            (uint)(param_5 < param_9 ||
                  param_9 - param_5 <
                  (uint)(param_4 < param_8 || param_8 - param_4 < (uint)(param_3 <= param_7))) <=
            uVar5 - local_74) goto LAB_0041460a;
        if (local_74 <= uVar5 &&
            (uint)(param_9 < param_5 ||
                  param_5 - param_9 <
                  (uint)(param_8 < param_4 || param_4 - param_8 < (uint)(param_7 <= param_3))) <=
            local_74 - uVar5) {
          piVar2 = &DAT_00433a38;
        }
        local_2c = param_6;
        if ((piVar2[1] & 1U) == 0) goto LAB_004146a2;
      }
      local_2c = param_6;
      if (*piVar2 != 0) goto LAB_004146a2;
      uVar5 = param_6 & 0x7fffffff;
      if (!(uVar5 < 0x7fff0000 ||
           0x7fff0000 - uVar5 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0))))) {
        local_2c = param_6 | 0x8000;
        goto LAB_004146a2;
      }
      if (!((uVar5 == 0x7fff0000 && param_4 == 0) && (param_5 == 0 && param_3 == 0))) {
LAB_004149d0:
        local_2c = param_6 & 0x80000000;
        local_60 = 0;
        param_5 = 0;
        local_5c = 0;
        goto LAB_004146a2;
      }
LAB_004149b6:
      local_60 = 0;
      local_5c = 0;
      param_5 = 0;
      local_2c = 0x7fff8000;
      goto LAB_004146a2;
    }
LAB_0041460a:
    uVar3 = (param_10 & 0x7fffffff) >> 0x10;
    if (uVar10 == 0) {
      FUN_0041f15c((undefined8 *)&local_58,0,param_3,param_4,param_5,local_74,0,0,0,0x40770000);
      uVar10 = (uStack_4c >> 0x10) - 0x78;
      local_74 = uStack_4c;
      local_60 = local_58;
      local_5c = uStack_54;
      if (uVar3 == 0) goto LAB_004146fa;
LAB_0041461e:
      local_68 = param_9;
      local_64 = param_7;
      local_3c = uVar5;
    }
    else {
      local_50 = param_5;
      if (uVar3 != 0) goto LAB_0041461e;
LAB_004146fa:
      FUN_0041f15c((undefined8 *)&local_48,0,param_7,param_8,param_9,uVar5,0,0,0,0x40770000);
      local_64 = local_48;
      local_68 = uStack_40;
      uVar3 = (local_3c >> 0x10) - 0x78;
      param_8 = local_44;
    }
    uVar4 = local_3c & 0xffff | 0x10000;
    uVar5 = local_74 & 0xffff | 0x10000;
    if ((int)uVar3 < (int)uVar10) {
      do {
        uVar8 = local_50 - local_68;
        iVar1 = (uVar5 - uVar4) - (uint)(local_50 < local_68);
        uVar9 = (local_5c - param_8) - (uint)(local_64 > local_60);
        iVar6 = iVar1 - (uint)(uVar8 == 0);
        uVar7 = uVar8 - 1;
        if (param_8 < local_5c || local_5c - param_8 < (uint)(local_64 <= local_60)) {
          iVar6 = iVar1;
          uVar7 = uVar8;
        }
        if (iVar6 < 0) {
          uVar5 = uVar5 << 1 | local_50 >> 0x1f;
          local_50 = local_50 << 1 | local_5c >> 0x1f;
        }
        else {
          if ((uVar7 == 0 && local_60 - local_64 == 0) && (iVar6 == 0 && uVar9 == 0)) {
            uVar5 = param_6 & 0x7fffffff;
            if (uVar5 < 0x7fff0000 ||
                0x7fff0000 - uVar5 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0)))) {
              if ((uVar5 == 0x7fff0000 && param_4 == 0) && (param_5 == 0 && param_3 == 0))
              goto LAB_004149b6;
              local_2c = param_6 & 0x80000000;
              local_60 = 0;
              param_5 = 0;
              local_5c = 0;
            }
            else {
              local_2c = param_6 | 0x8000;
              local_60 = param_3;
              local_5c = param_4;
            }
            goto LAB_004146a2;
          }
          uVar5 = iVar6 << 1 | uVar7 >> 0x1f;
          local_50 = uVar7 << 1 | uVar9 >> 0x1f;
          local_60 = local_60 - local_64;
          local_5c = uVar9;
        }
        local_5c = local_5c << 1 | local_60 >> 0x1f;
        uVar10 = uVar10 - 1;
        local_60 = local_60 << 1;
      } while ((int)uVar3 < (int)uVar10);
      uVar10 = uVar3;
    }
    uVar9 = local_50 - local_68;
    uVar7 = (uVar5 - uVar4) - (uint)(local_50 < local_68);
    uVar4 = uVar7 - (uVar9 == 0);
    uVar3 = uVar9 - 1;
    if (param_8 < local_5c || local_5c - param_8 < (uint)(local_64 <= local_60)) {
      uVar4 = uVar7;
      uVar3 = uVar9;
    }
    if (-1 < (int)uVar4) {
      bVar11 = local_60 < local_64;
      local_60 = local_60 - local_64;
      local_5c = (local_5c - param_8) - (uint)bVar11;
      local_50 = uVar3;
      uVar5 = uVar4;
      if ((uVar3 == 0 && local_60 == 0) && (uVar4 == 0 && local_5c == 0)) {
        uVar5 = param_6 & 0x7fffffff;
        if (!(uVar5 < 0x7fff0000 ||
             0x7fff0000 - uVar5 < (uint)(-param_5 < (uint)(-param_4 < (uint)(param_3 == 0))))) {
          local_2c = param_6 | 0x8000;
          local_60 = param_3;
          local_5c = param_4;
          goto LAB_004146a2;
        }
        if ((uVar5 != 0x7fff0000 || param_4 != 0) || (param_5 != 0 || param_3 != 0))
        goto LAB_004149d0;
        goto LAB_004149b6;
      }
    }
    param_5 = local_50;
    uVar3 = param_5;
    uVar4 = local_5c;
    if (uVar5 >> 0x10 == 0) {
      do {
        local_5c = uVar4 << 1 | local_60 >> 0x1f;
        param_5 = uVar3 << 1 | uVar4 >> 0x1f;
        uVar5 = uVar5 << 1 | uVar3 >> 0x1f;
        uVar10 = uVar10 - 1;
        local_60 = local_60 << 1;
        uVar3 = param_5;
        uVar4 = local_5c;
      } while (uVar5 < 0x10000);
    }
    uVar3 = param_6 >> 0x10 & 0x8000;
    if (0 < (int)uVar10) {
      local_2c = uVar5 & 0xffff | (uVar3 | uVar10) << 0x10;
      goto LAB_004146a2;
    }
    uVar3 = uVar3 | uVar10 + 0x78;
    FUN_0041f15c((undefined8 *)&local_38,uVar3,local_60,local_5c,param_5,
                 uVar5 & 0xffff | uVar3 << 0x10,0,0,0,0x3f870000);
  }
  local_60 = local_38;
  local_5c = local_34;
  param_5 = local_30;
LAB_004146a2:
  *param_1 = local_60;
  param_1[1] = local_5c;
  param_1[2] = param_5;
  param_1[3] = local_2c;
  return;
}

