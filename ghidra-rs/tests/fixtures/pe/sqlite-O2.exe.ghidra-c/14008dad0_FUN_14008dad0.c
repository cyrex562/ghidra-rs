
undefined8 FUN_14008dad0(longlong *param_1,undefined8 *param_2,int param_3,int param_4)

{
  undefined4 *puVar1;
  uint uVar2;
  longlong lVar3;
  int *piVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  uint *puVar8;
  uint *puVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  longlong lVar15;
  int *piVar16;
  char *pcVar17;
  char *pcVar18;
  longlong *plVar19;
  uint uVar20;
  undefined8 *puVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  int iVar24;
  ulonglong uVar25;
  longlong lVar26;
  undefined4 uVar27;
  undefined8 *puVar28;
  longlong lVar29;
  longlong *local_f0;
  undefined8 local_e8;
  code *local_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 *local_c0;
  int local_b4;
  undefined8 *local_b0;
  longlong local_a8;
  undefined4 local_9c;
  undefined8 *local_98;
  int *local_90;
  longlong local_88;
  int local_7c;
  undefined8 *local_78;
  undefined8 *local_70;
  longlong *local_68;
  byte local_59;
  
  lVar3 = *param_1;
  if ((*(byte *)(lVar3 + 0x5c) & 1) != 0) {
    return 0;
  }
  if (param_2[0xe] != 0) {
    return 0;
  }
  piVar16 = (int *)param_2[5];
  lVar26 = (longlong)param_3;
  local_a8 = lVar26 * 0x70;
  pcVar17 = *(char **)(piVar16 + lVar26 * 0x1c + 0xc);
  if (*(longlong *)(pcVar17 + 0x70) != 0) {
    return 0;
  }
  local_88 = param_1[0x2a];
  local_b4 = piVar16[lVar26 * 0x1c + 0x13];
  lVar29 = *(longlong *)(pcVar17 + 0x60);
  if (lVar29 == 0) {
    uVar20 = *(uint *)((longlong)param_2 + 4);
  }
  else {
    if (param_2[0xc] != 0) {
      return 0;
    }
    if (*(longlong *)(lVar29 + 0x18) != 0) {
      return 0;
    }
    uVar20 = *(uint *)((longlong)param_2 + 4);
    if ((uVar20 & 0x100) != 0) {
      return 0;
    }
  }
  local_78 = (undefined8 *)CONCAT44(local_78._4_4_,uVar20);
  iVar24 = **(int **)(pcVar17 + 0x28);
  if (iVar24 == 0) {
    return 0;
  }
  uVar2 = *(uint *)(pcVar17 + 4);
  if ((uVar2 & 1) != 0) {
    return 0;
  }
  if (lVar29 != 0) {
    if (param_4 != 0) {
      return 0;
    }
    if (1 < *piVar16) {
      return 0;
    }
  }
  piVar4 = (int *)param_2[9];
  if ((piVar4 != (int *)0x0) && (*(longlong *)(pcVar17 + 0x48) != 0)) {
    return 0;
  }
  if ((param_4 != 0) && (*(longlong *)(pcVar17 + 0x48) != 0)) {
    return 0;
  }
  if (lVar29 == 0) {
    if ((uVar2 & 0x2000) != 0) {
      return 0;
    }
  }
  else {
    if (param_2[6] != 0) {
      return 0;
    }
    if ((uVar2 & 0x2000) != 0 || (uVar20 & 1) != 0) {
      return 0;
    }
  }
  local_90 = piVar16 + lVar26 * 0x1c + 2;
  local_59 = *(byte *)(piVar16 + lVar26 * 0x1c + 0x11);
  local_9c = 0;
  if ((local_59 & 0x20) != 0) {
    if (param_4 != 0) {
      return 0;
    }
    if (1 < iVar24) {
      return 0;
    }
    local_9c = 1;
    if ((uVar20 & 1) != 0 ||
        *(char *)(*(longlong *)(*(int **)(pcVar17 + 0x28) + 10) + 0x3f) == '\x01') {
      return 0;
    }
  }
  local_98 = param_2;
  local_7c = param_3;
  local_68 = param_1;
  if (*(longlong *)(pcVar17 + 0x50) == 0) {
    local_70 = (undefined8 *)0x0;
  }
  else {
    if (param_4 != 0) {
      return 0;
    }
    if (*(longlong *)(pcVar17 + 0x48) != 0) {
      return 0;
    }
    if ((uVar20 & 1) != 0) {
      return 0;
    }
    if ((local_59 & 0x20) != 0) {
      return 0;
    }
    pcVar18 = pcVar17;
    while (pcVar18 != (char *)0x0) {
      if ((pcVar18[4] & 9U) != 0) {
        return 0;
      }
      if ((*(char **)(pcVar18 + 0x50) != (char *)0x0) && (*pcVar18 != -0x7a)) {
        return 0;
      }
      if (**(int **)(pcVar18 + 0x28) < 1) {
        return 0;
      }
      plVar19 = (longlong *)(pcVar18 + 0x70);
      pcVar18 = *(char **)(pcVar18 + 0x50);
      if (*plVar19 != 0) {
        return 0;
      }
    }
    if ((piVar4 != (int *)0x0) && (0 < (longlong)*piVar4)) {
      lVar26 = 0;
      do {
        if (*(short *)((longlong)piVar4 + lVar26 + 0x20) == 0) {
          return 0;
        }
        lVar26 = lVar26 + 0x20;
      } while ((longlong)*piVar4 * 0x20 != lVar26);
    }
    if ((uVar20 & 0x2000) != 0) {
      return 0;
    }
    local_70 = (undefined8 *)0x0;
    if (1 < *piVar16) {
      if (500 < *(int *)((longlong)param_1 + 0x84)) {
        return 0;
      }
      local_70 = (undefined8 *)
                 FUN_14000e500(lVar3,(longlong)*(int *)((longlong)param_1 + 0x34) * 4 + 4);
      if (local_70 != (undefined8 *)0x0) {
        *(undefined4 *)local_70 = *(undefined4 *)((longlong)local_68 + 0x34);
        goto LAB_14008dcf5;
      }
    }
    local_70 = (undefined8 *)0x0;
  }
LAB_14008dcf5:
  plVar19 = local_68;
  lVar26 = local_88;
  piVar16 = local_90;
  local_68[0x2a] = *(longlong *)(local_90 + 4);
  FUN_140080800(local_68);
  plVar19[0x2a] = lVar26;
  local_b0 = *(undefined8 **)(piVar16 + 10);
  FUN_140001fc0(lVar3,*(undefined8 **)(piVar16 + 2));
  FUN_140001fc0(lVar3,*(undefined8 **)(piVar16 + 4));
  FUN_140001fc0(lVar3,*(undefined8 **)(piVar16 + 6));
  piVar4 = local_90;
  piVar16[10] = 0;
  piVar16[0xb] = 0;
  piVar16[2] = 0;
  piVar16[3] = 0;
  piVar16[4] = 0;
  piVar16[5] = 0;
  piVar16[6] = 0;
  piVar16[7] = 0;
  lVar26 = *(longlong *)(pcVar17 + 0x50);
  if (lVar26 != 0) {
    local_78 = local_98 + 9;
    lVar29 = local_98[10];
    do {
      uVar5 = local_98[9];
      uVar6 = local_98[0xc];
      uVar7 = *(undefined8 *)(piVar4 + 8);
      piVar4[8] = 0;
      piVar4[9] = 0;
      local_98[0xc] = 0;
      *local_78 = 0;
      local_78[1] = 0;
      lVar15 = FUN_14007ee00(lVar3,(undefined1 *)local_98,0);
      local_98[0xc] = uVar6;
      local_98[9] = uVar5;
      *(undefined1 *)local_98 = 0x86;
      *(undefined8 *)(piVar4 + 8) = uVar7;
      if (lVar15 != 0) {
        iVar24 = *(int *)((longlong)local_68 + 0x84) + 1;
        *(int *)((longlong)local_68 + 0x84) = iVar24;
        *(int *)(lVar15 + 0x10) = iVar24;
        if ((local_70 != (undefined8 *)0x0) && (*(char *)(lVar3 + 99) == '\0')) {
          FUN_140099f50((longlong)local_68,lVar15,local_7c,(longlong)local_70);
        }
        *(longlong *)(lVar15 + 0x50) = lVar29;
        if (lVar29 != 0) {
          *(longlong *)(lVar29 + 0x58) = lVar15;
        }
        *(undefined8 **)(lVar15 + 0x58) = local_98;
        lVar29 = lVar15;
      }
      local_98[10] = lVar29;
      lVar26 = *(longlong *)(lVar26 + 0x50);
    } while (lVar26 != 0);
  }
  FUN_140001fc0(lVar3,local_70);
  if (*(char *)(lVar3 + 99) == '\0') {
    lVar26 = *(longlong *)(local_90 + 8);
    if (lVar26 != 0) {
      if (*(int *)(lVar26 + 0x2c) == 1) {
        plVar19 = (longlong *)local_68[0x14];
        if ((longlong *)local_68[0x14] == (longlong *)0x0) {
          plVar19 = local_68;
        }
        FUN_1400896f0(plVar19,FUN_140001bb0,lVar26);
      }
      else {
        *(int *)(lVar26 + 0x2c) = *(int *)(lVar26 + 0x2c) + -1;
      }
      local_90[8] = 0;
      local_90[9] = 0;
    }
    local_7c = local_7c + 1;
    uVar27 = 0xffffffff;
    puVar21 = local_98;
    puVar28 = local_b0;
    do {
      if (puVar21 == local_98) {
        uVar20 = (uint)*(byte *)(local_90 + 0xf);
      }
      else {
        uVar20 = 0;
      }
      puVar8 = (uint *)puVar28[5];
      uVar2 = *puVar8;
      uVar23 = (ulonglong)uVar2;
      piVar16 = (int *)puVar21[5];
      if ((int)uVar2 < 2) {
        if (uVar2 == 1) {
          local_88 = CONCAT44(local_88._4_4_,uVar20);
          goto LAB_14008df43;
        }
        local_78 = (undefined8 *)((ulonglong)local_78 & 0xffffffff00000000);
      }
      else {
        local_88 = CONCAT44(local_88._4_4_,uVar20);
        piVar16 = FUN_140099fc0(local_68,piVar16,uVar2 - 1,local_7c);
        if (piVar16 == (int *)0x0) break;
        puVar21[5] = piVar16;
LAB_14008df43:
        lVar26 = local_a8;
        lVar29 = 8;
        uVar22 = uVar23;
        local_c0 = puVar28;
        local_70 = puVar21;
        do {
          FUN_1400509d0(lVar3,*(ulonglong **)((longlong)piVar16 + lVar29 + lVar26 + 0x50));
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x60);
          uVar5 = puVar21[1];
          puVar28 = (undefined8 *)((longlong)piVar16 + lVar29 + lVar26 + 0x60);
          *puVar28 = *puVar21;
          puVar28[1] = uVar5;
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x50);
          uVar5 = puVar21[1];
          puVar28 = (undefined8 *)((longlong)piVar16 + lVar29 + lVar26 + 0x50);
          *puVar28 = *puVar21;
          puVar28[1] = uVar5;
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x40);
          uVar5 = puVar21[1];
          puVar28 = (undefined8 *)((longlong)piVar16 + lVar29 + lVar26 + 0x40);
          *puVar28 = *puVar21;
          puVar28[1] = uVar5;
          puVar1 = (undefined4 *)((longlong)puVar8 + lVar29);
          uVar27 = *puVar1;
          uVar10 = puVar1[1];
          uVar11 = puVar1[2];
          uVar12 = puVar1[3];
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x10);
          uVar5 = *puVar21;
          uVar6 = puVar21[1];
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x20);
          uVar7 = *puVar21;
          uVar13 = puVar21[1];
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x30);
          uVar14 = puVar21[1];
          puVar28 = (undefined8 *)((longlong)piVar16 + lVar29 + lVar26 + 0x30);
          *puVar28 = *puVar21;
          puVar28[1] = uVar14;
          puVar21 = (undefined8 *)((longlong)piVar16 + lVar29 + lVar26 + 0x20);
          *puVar21 = uVar7;
          puVar21[1] = uVar13;
          puVar21 = (undefined8 *)((longlong)piVar16 + lVar29 + lVar26 + 0x10);
          *puVar21 = uVar5;
          puVar21[1] = uVar6;
          puVar1 = (undefined4 *)((longlong)piVar16 + lVar29 + lVar26);
          *puVar1 = uVar27;
          puVar1[1] = uVar10;
          puVar1[2] = uVar11;
          puVar1[3] = uVar12;
          uVar27 = *(undefined4 *)((longlong)puVar8 + lVar29 + 0x44);
          *(undefined8 *)((longlong)puVar8 + lVar29) = 0;
          ((undefined8 *)((longlong)puVar8 + lVar29))[1] = 0;
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x10);
          *puVar21 = 0;
          puVar21[1] = 0;
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x20);
          *puVar21 = 0;
          puVar21[1] = 0;
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x30);
          *puVar21 = 0;
          puVar21[1] = 0;
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x50);
          *puVar21 = 0;
          puVar21[1] = 0;
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x60);
          *puVar21 = 0;
          puVar21[1] = 0;
          puVar21 = (undefined8 *)((longlong)puVar8 + lVar29 + 0x40);
          *puVar21 = 0;
          puVar21[1] = 0;
          lVar29 = lVar29 + 0x70;
          uVar22 = uVar22 - 1;
        } while (uVar22 != 0);
        local_78 = (undefined8 *)
                   CONCAT44(local_78._4_4_,(int)CONCAT71((uint7)(uint3)((uint)uVar27 >> 8),1));
        puVar21 = local_70;
        puVar28 = local_c0;
        uVar20 = (uint)local_88;
      }
      *(char *)((longlong)piVar16 + local_a8 + 0x44) = (char)uVar20;
      puVar8 = (uint *)puVar28[9];
      if ((puVar8 != (uint *)0x0) && ((*(byte *)((longlong)puVar21 + 6) & 0x40) == 0)) {
        uVar20 = *puVar8;
        if (0 < (int)uVar20) {
          if (uVar20 < 8) {
            uVar22 = 0;
          }
          else {
            uVar22 = 0;
            puVar9 = puVar8;
            do {
              *(undefined2 *)(puVar9 + 8) = 0;
              *(undefined2 *)(puVar9 + 0x10) = 0;
              *(undefined2 *)(puVar9 + 0x18) = 0;
              *(undefined2 *)(puVar9 + 0x20) = 0;
              *(undefined2 *)(puVar9 + 0x28) = 0;
              *(undefined2 *)(puVar9 + 0x30) = 0;
              *(undefined2 *)(puVar9 + 0x38) = 0;
              *(undefined2 *)(puVar9 + 0x40) = 0;
              uVar22 = uVar22 + 8;
              puVar9 = puVar9 + 0x40;
            } while ((uVar20 & 0x7ffffff8) != uVar22);
            if ((uVar20 & 7) == 0) goto LAB_14008e0d5;
          }
          uVar25 = 0;
          do {
            *(undefined2 *)((longlong)puVar8 + uVar25 + uVar22 * 0x20 + 0x20) = 0;
            uVar25 = uVar25 + 0x20;
          } while ((uVar20 & 7) << 5 != uVar25);
        }
LAB_14008e0d5:
        puVar21[9] = puVar8;
        puVar28[9] = 0;
      }
      pcVar17 = (char *)puVar28[6];
      puVar28[6] = 0;
      if ((local_59 & 0x20) != 0) {
        FUN_140089db0(pcVar17,uVar27);
      }
      if (pcVar17 != (char *)0x0) {
        if ((char *)puVar21[6] != (char *)0x0) {
          pcVar17 = (char *)FUN_14005c270(local_68,0x2c,pcVar17,(char *)puVar21[6]);
        }
        puVar21[6] = pcVar17;
      }
      if (*(char *)(lVar3 + 99) == '\0') {
        local_e8 = (code *)CONCAT44(uVar27,local_b4);
        local_e0 = (code *)CONCAT44(local_e0._4_4_,local_9c);
        local_d8 = puVar28[4];
        local_f0 = local_68;
        FUN_14009a260(&local_f0,(longlong)puVar21,0);
      }
      *(uint *)((longlong)puVar21 + 4) =
           *(uint *)((longlong)puVar21 + 4) | *(uint *)((longlong)puVar28 + 4) & 0x100;
      if (puVar28[0xc] != 0) {
        puVar21[0xc] = puVar28[0xc];
        puVar28[0xc] = 0;
      }
      if ((char)local_78 != '\0') {
        lVar26 = (longlong)piVar16 + local_a8 + 8;
        do {
          FUN_14009a420((longlong)puVar21,lVar26);
          lVar26 = lVar26 + 0x70;
          uVar23 = uVar23 - 1;
        } while (uVar23 != 0);
      }
      puVar21 = (undefined8 *)puVar21[10];
      puVar28 = (undefined8 *)puVar28[10];
    } while (puVar21 != (undefined8 *)0x0);
    puVar21 = local_b0;
    local_d8 = 0;
    uStack_d0 = 0;
    local_c8 = 0;
    local_f0 = local_68;
    local_e8 = FUN_140099ba0;
    local_e0 = FUN_140089e40;
    FUN_14007c190((longlong *)&local_f0,(longlong)local_b0);
    if (puVar21 != (undefined8 *)0x0) {
      FUN_140050200(lVar3,puVar21,1);
    }
  }
  else {
    *(undefined8 **)(local_90 + 10) = local_b0;
  }
  return 1;
}

