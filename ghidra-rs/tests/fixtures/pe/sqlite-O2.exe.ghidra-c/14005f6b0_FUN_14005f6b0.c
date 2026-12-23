
void FUN_14005f6b0(undefined **param_1,longlong *param_2,longlong *param_3,longlong *param_4,
                  int *param_5,undefined8 *param_6,int param_7,int param_8)

{
  byte *pbVar1;
  undefined *puVar2;
  undefined *puVar3;
  uint uVar4;
  ulonglong uVar5;
  undefined8 *puVar6;
  longlong lVar7;
  longlong *plVar8;
  int iVar9;
  undefined **local_f0;
  code *local_e8;
  undefined8 local_e0;
  undefined8 uStack_d8;
  undefined8 local_d0;
  undefined8 uStack_c8;
  undefined **local_c0;
  undefined **local_b8;
  code *local_b0;
  code *local_a8;
  code *local_a0;
  undefined4 local_98;
  undefined2 local_94;
  undefined ***local_90;
  undefined8 local_88;
  undefined1 local_80;
  undefined8 local_78;
  undefined *local_70;
  longlong *local_68;
  longlong *local_60;
  longlong local_58;
  undefined8 uStack_50;
  
  puVar2 = *param_1;
  if (*(short *)(param_1 + 0x21) < 1) {
    local_60 = param_2;
    FUN_140059fa0((longlong *)param_1,param_3,param_4,param_7,1,0,param_8);
    puVar3 = param_1[0x27];
    if ((puVar3 != (undefined *)0x0) && (*(int *)(param_1 + 6) == 0)) {
      puVar3[0x31] = puVar3[0x31] | 2;
      if ((int)param_4[1] != 0) {
        if ((*param_1)[0xc5] == '\0') {
          uVar5 = FUN_140080e80((longlong)*param_1,param_3);
          if ((int)uVar5 < 0) {
            FUN_1400117e0((longlong *)param_1);
          }
          param_3 = param_4;
        }
        else {
          FUN_1400117e0((longlong *)param_1);
          param_3 = (longlong *)0x0;
        }
      }
      if (*(longlong *)(puVar3 + 0x60) == 0) {
        iVar9 = -0x8000;
      }
      else {
        plVar8 = (longlong *)(*(longlong *)(puVar2 + 0x20) + 0x18);
        iVar9 = -1;
        do {
          iVar9 = iVar9 + 1;
          lVar7 = *plVar8;
          plVar8 = plVar8 + 4;
        } while (lVar7 != *(longlong *)(puVar3 + 0x60));
      }
      local_78 = *(undefined8 *)(*(longlong *)(*param_1 + 0x20) + (longlong)iVar9 * 0x20);
      local_88 = *(undefined8 *)(*(longlong *)(*param_1 + 0x20) + 0x18 + (longlong)iVar9 * 0x20);
      local_70 = &DAT_140104759;
      local_80 = iVar9 == 1;
      local_b0 = FUN_14008b340;
      local_a8 = FUN_14008b390;
      local_a0 = FUN_14007c620;
      local_98 = 0;
      local_94 = 0;
      local_90 = &local_c0;
      local_c0 = param_1;
      local_b8 = param_1;
      local_68 = param_3;
      uVar4 = FUN_14007c190((longlong *)&local_b8,(longlong)param_6);
      if (uVar4 == 0) {
        *(byte *)((longlong)param_6 + 6) = *(byte *)((longlong)param_6 + 6) | 0x20;
        if (*(byte *)((longlong)param_1 + 0x10c) < 2) {
          puVar6 = (undefined8 *)FUN_14007ee00((longlong)puVar2,(undefined1 *)param_6,1);
        }
        else {
          puVar6 = param_6;
          param_6 = (undefined8 *)0x0;
        }
        *(undefined8 **)(puVar3 + 0x40) = puVar6;
        puVar6 = FUN_14007f0d0((longlong)puVar2,param_5,1);
        *(undefined8 **)(puVar3 + 0x20) = puVar6;
        puVar3[0x3f] = 2;
        if (puVar2[99] == '\0') {
          uStack_50._0_4_ = 0;
          if (*param_1[0x1f] != ';') {
            uStack_50._0_4_ = (int)param_1[0x20];
          }
          local_58 = (longlong)(((int)param_1[0x1f] + (int)uStack_50) - (int)*local_60) + *local_60;
          do {
            pbVar1 = (byte *)(local_58 + -1);
            local_58 = local_58 + -1;
          } while (((&DAT_1400fd560)[*pbVar1] & 1) != 0);
          uStack_50 = CONCAT44((int)((ulonglong)param_1[0x20] >> 0x20),1);
          FUN_14005a7e0(param_1,(longlong *)0x0,&local_58,0,(byte *)0x0);
        }
      }
    }
  }
  else {
    FUN_1400117e0((longlong *)param_1);
  }
  if (param_6 != (undefined8 *)0x0) {
    FUN_140050200((longlong)puVar2,param_6,1);
  }
  if (1 < *(byte *)((longlong)param_1 + 0x10c)) {
    if (param_5 == (int *)0x0) {
      return;
    }
    local_d0 = 0;
    uStack_c8 = 0;
    local_e0 = 0;
    uStack_d8 = 0;
    local_e8 = FUN_14008a290;
    iVar9 = *param_5;
    local_f0 = param_1;
    if (0 < iVar9) {
      plVar8 = (longlong *)(param_5 + 2);
      for (; ((*plVar8 == 0 || (uVar4 = FUN_14007c080((longlong)&local_f0,*plVar8), uVar4 == 0)) &&
             (1 < iVar9)); iVar9 = iVar9 + -1) {
        plVar8 = plVar8 + 4;
      }
      iVar9 = *param_5;
      if (0 < (longlong)iVar9) {
        lVar7 = 0;
        do {
          if (((*(byte *)(param_5 + lVar7 * 8 + 7) & 3) == 0) &&
             (plVar8 = (longlong *)param_1[0x31], plVar8 != (longlong *)0x0)) {
            do {
              if (*plVar8 == *(longlong *)((longlong)(param_5 + 2) + (lVar7 * 4 + 1) * 8)) {
                *plVar8 = 0;
                break;
              }
              plVar8 = (longlong *)plVar8[3];
            } while (plVar8 != (longlong *)0x0);
          }
          lVar7 = lVar7 + 1;
        } while (lVar7 != iVar9);
      }
    }
  }
  if (param_5 != (int *)0x0) {
    FUN_140055d40((longlong)puVar2,param_5);
  }
  return;
}

