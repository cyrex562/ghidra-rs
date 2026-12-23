
void FUN_14006e7e0(longlong *param_1,undefined8 *param_2,undefined8 *param_3)

{
  ulonglong uVar1;
  int *piVar2;
  undefined8 *puVar3;
  uint uVar4;
  undefined8 *puVar5;
  longlong *plVar6;
  undefined8 *puVar7;
  ulonglong *puVar8;
  longlong lVar9;
  ulonglong *puVar10;
  int iVar11;
  longlong lVar12;
  byte *pbVar13;
  uint uVar14;
  undefined8 local_178;
  undefined8 uStack_170;
  undefined8 local_168;
  undefined8 uStack_160;
  undefined8 local_158;
  longlong lStack_150;
  undefined8 local_148;
  undefined8 uStack_140;
  undefined8 local_138;
  undefined8 uStack_130;
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  longlong *local_f8;
  longlong *local_f0;
  code *local_e8;
  code *local_e0;
  code *local_d8;
  undefined4 local_d0;
  undefined2 local_cc;
  longlong **local_c8;
  undefined8 local_c0;
  undefined1 local_b8;
  undefined8 local_b0;
  char *local_a8;
  byte **local_a0;
  byte *local_98;
  uint local_90;
  longlong *local_88;
  byte *local_80;
  longlong *local_78;
  longlong local_70;
  undefined8 *local_68;
  longlong local_60;
  
  lVar12 = *param_1;
  puVar8 = (ulonglong *)param_1[0x29];
  param_1[0x29] = 0;
  if (puVar8 == (ulonglong *)0x0 || (int)param_1[6] != 0) goto LAB_14006ed29;
  if (puVar8[5] == 0) {
    uVar14 = 0xffff8000;
  }
  else {
    puVar10 = (ulonglong *)(*(longlong *)(lVar12 + 0x20) + 0x18);
    uVar14 = 0xffffffff;
    do {
      uVar14 = uVar14 + 1;
      uVar1 = *puVar10;
      puVar10 = puVar10 + 4;
    } while (uVar1 != puVar8[5]);
  }
  pbVar13 = (byte *)*puVar8;
  puVar8[7] = (ulonglong)param_2;
  if (param_2 != (undefined8 *)0x0) {
    puVar5 = param_2;
    do {
      puVar5[1] = puVar8;
      puVar5 = (undefined8 *)puVar5[10];
    } while (puVar5 != (undefined8 *)0x0);
  }
  local_98 = pbVar13;
  local_68 = param_3;
  if (pbVar13 == (byte *)0x0) {
    local_90 = 0;
  }
  else {
    local_90 = FUN_1400d1d60((longlong)pbVar13);
    local_90 = local_90 & 0x3fffffff;
  }
  local_70 = (longlong)(int)uVar14 * 0x20;
  local_b0 = *(undefined8 *)(*(longlong *)(lVar12 + 0x20) + local_70);
  local_c0 = *(undefined8 *)(*(longlong *)(lVar12 + 0x20) + 0x18 + local_70);
  local_b8 = uVar14 == 1;
  local_a8 = "trigger";
  local_a0 = &local_98;
  local_e8 = FUN_14008b340;
  local_e0 = FUN_14008b390;
  local_d8 = FUN_14007c620;
  local_d0 = 0;
  local_cc = 0;
  local_c8 = &local_f8;
  local_f8 = param_1;
  local_f0 = param_1;
  if (param_2 != (undefined8 *)0x0) {
    local_88 = param_1;
    local_80 = pbVar13;
    local_60 = lVar12;
    do {
      lVar12 = local_60;
      uVar4 = FUN_14007c190((longlong *)&local_f0,param_2[2]);
      if ((uVar4 != 0) ||
         ((param_2[5] != 0 && (uVar4 = FUN_14007c080((longlong)&local_f0,param_2[5]), uVar4 != 0))))
      goto LAB_14006ed26;
      piVar2 = (int *)param_2[6];
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        plVar6 = (longlong *)(piVar2 + 2);
        iVar11 = *piVar2 + 1;
        do {
          if ((*plVar6 != 0) && (uVar4 = FUN_14007c080((longlong)&local_f0,*plVar6), uVar4 != 0))
          goto LAB_14006eb65;
          plVar6 = plVar6 + 4;
          iVar11 = iVar11 + -1;
        } while (1 < iVar11);
      }
      if (param_2[4] != 0) {
        local_158 = 0;
        local_108 = 0;
        uStack_100 = 0;
        local_118 = 0;
        uStack_110 = 0;
        local_128 = 0;
        uStack_120 = 0;
        local_138 = 0;
        uStack_130 = 0;
        local_148 = 0;
        uStack_140 = 0;
        local_168 = 0;
        uStack_160 = 0;
        local_178 = 0;
        uStack_170 = 0;
        lStack_150 = param_2[4];
        uVar4 = FUN_14007c190((longlong *)&local_f0,(longlong)&local_178);
        if (uVar4 != 0) {
LAB_14006eb65:
          param_2 = (undefined8 *)0x0;
          lVar12 = local_60;
          goto LAB_14006ed29;
        }
      }
      param_1 = local_88;
      pbVar13 = local_80;
      lVar12 = local_60;
      for (puVar5 = (undefined8 *)param_2[8]; local_88 = param_1, local_80 = pbVar13,
          local_60 = lVar12, puVar5 != (undefined8 *)0x0; puVar5 = (undefined8 *)puVar5[4]) {
        piVar2 = (int *)*puVar5;
        if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
          plVar6 = (longlong *)(piVar2 + 2);
          iVar11 = *piVar2 + 1;
          do {
            if ((*plVar6 != 0) && (uVar4 = FUN_14007c080((longlong)&local_f0,*plVar6), uVar4 != 0))
            goto LAB_14006eb65;
            plVar6 = plVar6 + 4;
            iVar11 = iVar11 + -1;
          } while (1 < iVar11);
        }
        if ((puVar5[1] != 0) && (uVar4 = FUN_14007c080((longlong)&local_f0,puVar5[1]), uVar4 != 0))
        goto LAB_14006eb65;
        piVar2 = (int *)puVar5[2];
        if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
          plVar6 = (longlong *)(piVar2 + 2);
          iVar11 = *piVar2 + 1;
          do {
            if ((*plVar6 != 0) && (uVar4 = FUN_14007c080((longlong)&local_f0,*plVar6), uVar4 != 0))
            goto LAB_14006eb65;
            plVar6 = plVar6 + 4;
            iVar11 = iVar11 + -1;
          } while (1 < iVar11);
        }
        if ((puVar5[3] != 0) && (uVar4 = FUN_14007c080((longlong)&local_f0,puVar5[3]), uVar4 != 0))
        goto LAB_14006eb65;
        param_1 = local_88;
        pbVar13 = local_80;
        lVar12 = local_60;
      }
      param_2 = (undefined8 *)param_2[10];
    } while (param_2 != (undefined8 *)0x0);
  }
  if ((puVar8[3] == 0) || (uVar4 = FUN_14007c080((longlong)&local_f0,puVar8[3]), uVar4 == 0)) {
    if (*(byte *)((longlong)param_1 + 0x10c) < 2) {
      puVar10 = puVar8;
      if (*(char *)(lVar12 + 0xc5) == '\0') {
        plVar6 = (longlong *)param_1[2];
        if (plVar6 == (longlong *)0x0) {
          if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
            *(undefined1 *)((longlong)param_1 + 0x23) = 1;
          }
          plVar6 = FUN_1400119b0(param_1);
          if (plVar6 == (longlong *)0x0) goto LAB_14006ed26;
        }
        puVar7 = (undefined8 *)0x0;
        local_78 = plVar6;
        FUN_140080d00(param_1,0,uVar14);
        puVar5 = (undefined8 *)*local_68;
        if (puVar5 != (undefined8 *)0x0) {
          local_68 = (undefined8 *)(ulonglong)*(uint *)(local_68 + 1);
          puVar7 = FUN_14001cfd0(lVar12,(longlong)local_68 + 1);
          puVar3 = local_68;
          if (puVar7 == (undefined8 *)0x0) {
            puVar7 = (undefined8 *)0x0;
          }
          else {
            FUN_1400d2d90(puVar7,puVar5,(ulonglong)local_68);
            *(undefined1 *)((longlong)puVar7 + (longlong)puVar3) = 0;
          }
        }
        FUN_140082750(param_1,
                      "INSERT INTO %Q.sqlite_master VALUES(\'trigger\',%Q,%Q,0,\'CREATE TRIGGER %q\')"
                      ,*(undefined8 *)(*(longlong *)(lVar12 + 0x20) + local_70),pbVar13);
        FUN_140001fc0(lVar12,puVar7);
        FUN_140082990(param_1,uVar14);
        plVar6 = (longlong *)FUN_140011980();
        FUN_140082a20(local_78,uVar14,plVar6,0);
      }
    }
    else {
      param_1[0x29] = (longlong)puVar8;
      puVar10 = (ulonglong *)0x0;
    }
    puVar8 = puVar10;
    if (*(char *)(lVar12 + 0xc5) != '\0') {
      puVar8 = (ulonglong *)
               FUN_14004e370((uint *)(*(longlong *)(*(longlong *)(lVar12 + 0x20) + 0x18 + local_70)
                                     + 0x38),pbVar13,(longlong)puVar10);
      if (puVar8 != (ulonglong *)0x0) {
        if ((*(char *)(lVar12 + 99) == '\0') && (*(char *)(lVar12 + 100) == '\0')) {
          *(undefined1 *)(lVar12 + 99) = 1;
          if (0 < *(int *)(lVar12 + 0xe4)) {
            *(undefined4 *)(lVar12 + 0x198) = 1;
          }
          *(int *)(lVar12 + 0x1a0) = *(int *)(lVar12 + 0x1a0) + 1;
          *(undefined2 *)(lVar12 + 0x1a4) = 0;
          if (*(longlong *)(lVar12 + 0x160) != 0) {
            *(undefined4 *)(*(longlong *)(lVar12 + 0x160) + 0x18) = 7;
          }
        }
        param_2 = (undefined8 *)0x0;
        goto LAB_14006ed29;
      }
      if (puVar10[5] == puVar10[6]) {
        lVar9 = FUN_14004e290((uint *)(puVar10[6] + 8),(byte *)puVar10[1]);
        puVar10[8] = *(ulonglong *)(lVar9 + 0x58);
        *(ulonglong **)(lVar9 + 0x58) = puVar10;
      }
      puVar8 = (ulonglong *)0x0;
    }
  }
LAB_14006ed26:
  param_2 = (undefined8 *)0x0;
LAB_14006ed29:
  FUN_140001980(lVar12,puVar8);
  FUN_140055960(lVar12,param_2);
  return;
}

