
int FUN_140078d80(longlong *param_1,char *param_2)

{
  char cVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  longlong *plVar4;
  byte *pbVar5;
  uint uVar6;
  int iVar7;
  undefined8 uVar8;
  char *pcVar9;
  undefined8 *puVar10;
  ulonglong uVar11;
  longlong lVar12;
  undefined1 uVar13;
  longlong lVar14;
  undefined1 *puVar15;
  int iVar16;
  char *pcVar17;
  byte local_70 [4];
  uint local_6c;
  undefined4 local_68;
  undefined8 local_64;
  undefined8 local_58;
  int local_48;
  uint local_44;
  
  if ((int)param_1[6] != 0) {
    return 0;
  }
  plVar4 = (longlong *)param_1[2];
  pbVar5 = *(byte **)(param_2 + 0x20);
  if ((*(uint *)(param_2 + 4) & 0x2000000) != 0) {
    FUN_14007d180(param_1,'\0',"REUSE SUBQUERY %d",(ulonglong)*(uint *)(pbVar5 + 0x10));
    uVar3 = *(undefined4 *)(param_2 + 0x40);
    uVar2 = *(undefined4 *)(param_2 + 0x44);
    iVar7 = (int)plVar4[0x13];
    lVar12 = (longlong)iVar7;
    if (iVar7 < *(int *)((longlong)plVar4 + 0x9c)) {
      *(int *)(plVar4 + 0x13) = iVar7 + 1;
      lVar14 = plVar4[0x12];
      *(undefined4 *)(lVar14 + lVar12 * 0x18) = 0xc;
      *(undefined4 *)(lVar14 + 4 + lVar12 * 0x18) = uVar2;
      *(undefined4 *)(lVar14 + 8 + lVar12 * 0x18) = uVar3;
      *(undefined4 *)(lVar14 + 0xc + lVar12 * 0x18) = 0;
      *(undefined8 *)(lVar14 + 0x10 + lVar12 * 0x18) = 0;
      return *(int *)(param_2 + 0x2c);
    }
    FUN_1400535b0((longlong)plVar4,0xc,uVar2,uVar3,0);
    return *(int *)(param_2 + 0x2c);
  }
  *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x2000000;
  iVar16 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar16;
  *(int *)(param_2 + 0x44) = iVar16;
  iVar7 = (int)plVar4[0x13];
  lVar12 = (longlong)iVar7;
  if (iVar7 < *(int *)((longlong)plVar4 + 0x9c)) {
    iVar7 = iVar7 + 1;
    *(int *)(plVar4 + 0x13) = iVar7;
    lVar14 = plVar4[0x12];
    *(undefined8 *)(lVar14 + lVar12 * 0x18) = 0x46;
    *(int *)(lVar14 + 8 + lVar12 * 0x18) = iVar16;
    *(undefined4 *)(lVar14 + 0xc + lVar12 * 0x18) = 0;
    *(undefined8 *)(lVar14 + 0x10 + lVar12 * 0x18) = 0;
  }
  else {
    iVar7 = FUN_1400535b0((longlong)plVar4,0x46,0,iVar16,0);
    iVar7 = iVar7 + 1;
  }
  *(int *)(param_2 + 0x40) = iVar7;
  local_48 = 0;
  if ((param_2[4] & 0x20U) == 0) {
    local_48 = (int)plVar4[0x13];
    if (local_48 < *(int *)((longlong)plVar4 + 0x9c)) {
      lVar14 = (longlong)local_48;
      *(int *)(plVar4 + 0x13) = local_48 + 1;
      lVar12 = plVar4[0x12];
      *(undefined1 *)(lVar12 + lVar14 * 0x18) = 0x11;
      puVar10 = (undefined8 *)(lVar12 + 1 + lVar14 * 0x18);
      *puVar10 = 0;
      puVar10[1] = 0;
      *(undefined8 *)(lVar12 + 0x10 + lVar14 * 0x18) = 0;
    }
    else {
      local_48 = FUN_1400535b0((longlong)plVar4,0x11,0,0,0);
    }
  }
  pcVar17 = "";
  if (local_48 == 0) {
    pcVar17 = "CORRELATED ";
  }
  FUN_14007d180(param_1,'\x01',"%sSCALAR SUBQUERY %d",pcVar17);
  cVar1 = *param_2;
  iVar7 = 1;
  if (cVar1 == -0x77) {
    iVar7 = **(int **)(pbVar5 + 0x20);
  }
  local_6c = (int)param_1[7] + 1;
  pcVar17 = (char *)(ulonglong)local_6c;
  iVar16 = (int)param_1[7] + iVar7;
  local_68 = 0;
  local_58 = 0;
  local_64 = 0;
  *(int *)(param_1 + 7) = iVar16;
  if (cVar1 == -0x77) {
    local_70[0] = 10;
    local_64 = CONCAT44(iVar7,local_6c);
    iVar7 = (int)plVar4[0x13];
    lVar12 = (longlong)iVar7;
    if (iVar7 < *(int *)((longlong)plVar4 + 0x9c)) {
      *(int *)(plVar4 + 0x13) = iVar7 + 1;
      lVar14 = plVar4[0x12];
      *(undefined8 *)(lVar14 + lVar12 * 0x18) = 0x49;
      *(uint *)(lVar14 + 8 + lVar12 * 0x18) = local_6c;
      *(int *)(lVar14 + 0xc + lVar12 * 0x18) = iVar16;
      *(undefined8 *)(lVar14 + 0x10 + lVar12 * 0x18) = 0;
    }
    else {
      uVar13 = 0x49;
LAB_14007904e:
      FUN_1400535b0((longlong)plVar4,uVar13,0,local_6c,iVar16);
    }
  }
  else {
    local_70[0] = 3;
    iVar7 = (int)plVar4[0x13];
    lVar12 = (longlong)iVar7;
    if (*(int *)((longlong)plVar4 + 0x9c) <= iVar7) {
      iVar16 = 0;
      uVar13 = 0x46;
      goto LAB_14007904e;
    }
    *(int *)(plVar4 + 0x13) = iVar7 + 1;
    lVar14 = plVar4[0x12];
    *(undefined8 *)(lVar14 + lVar12 * 0x18) = 0x46;
    *(uint *)(lVar14 + 8 + lVar12 * 0x18) = local_6c;
    *(undefined4 *)(lVar14 + 0xc + lVar12 * 0x18) = 0;
    *(undefined8 *)(lVar14 + 0x10 + lVar12 * 0x18) = 0;
  }
  lVar12 = *param_1;
  if (*(longlong *)(pbVar5 + 0x60) != 0) {
    local_44 = 0;
    uVar8 = FUN_14004f7b0(&DAT_14010407a,&local_44);
    pcVar9 = (char *)FUN_14001cfd0(lVar12,(ulonglong)((int)uVar8 == 0) * 2 + 0x48);
    if (pcVar9 == (char *)0x0) {
      puVar10 = (undefined8 *)0x0;
    }
    else {
      pcVar9[0] = '\0';
      pcVar9[1] = '\0';
      pcVar9[2] = '\0';
      pcVar9[3] = '\0';
      pcVar9[4] = '\0';
      pcVar9[5] = '\0';
      pcVar9[6] = '\0';
      pcVar9[7] = '\0';
      pcVar9[8] = '\0';
      pcVar9[9] = '\0';
      pcVar9[10] = '\0';
      pcVar9[0xb] = '\0';
      pcVar9[0xc] = '\0';
      pcVar9[0xd] = '\0';
      pcVar9[0xe] = '\0';
      pcVar9[0xf] = '\0';
      pcVar9[0x30] = '\0';
      pcVar9[0x31] = '\0';
      pcVar9[0x32] = '\0';
      pcVar9[0x33] = '\0';
      pcVar9[0x34] = '\0';
      pcVar9[0x35] = '\0';
      pcVar9[0x36] = '\0';
      pcVar9[0x37] = '\0';
      pcVar9[0x38] = '\0';
      pcVar9[0x39] = '\0';
      pcVar9[0x3a] = '\0';
      pcVar9[0x3b] = '\0';
      pcVar9[0x3c] = '\0';
      pcVar9[0x3d] = '\0';
      pcVar9[0x3e] = '\0';
      pcVar9[0x3f] = '\0';
      pcVar9[0x20] = '\0';
      pcVar9[0x21] = '\0';
      pcVar9[0x22] = '\0';
      pcVar9[0x23] = '\0';
      pcVar9[0x24] = '\0';
      pcVar9[0x25] = '\0';
      pcVar9[0x26] = '\0';
      pcVar9[0x27] = '\0';
      pcVar9[0x28] = '\0';
      pcVar9[0x29] = '\0';
      pcVar9[0x2a] = '\0';
      pcVar9[0x2b] = '\0';
      pcVar9[0x2c] = '\0';
      pcVar9[0x2d] = '\0';
      pcVar9[0x2e] = '\0';
      pcVar9[0x2f] = '\0';
      pcVar9[0x10] = '\0';
      pcVar9[0x11] = '\0';
      pcVar9[0x12] = '\0';
      pcVar9[0x13] = '\0';
      pcVar9[0x14] = '\0';
      pcVar9[0x15] = '\0';
      pcVar9[0x16] = '\0';
      pcVar9[0x17] = '\0';
      pcVar9[0x18] = '\0';
      pcVar9[0x19] = '\0';
      pcVar9[0x1a] = '\0';
      pcVar9[0x1b] = '\0';
      pcVar9[0x1c] = '\0';
      pcVar9[0x1d] = '\0';
      pcVar9[0x1e] = '\0';
      pcVar9[0x1f] = '\0';
      pcVar9[0x40] = '\0';
      pcVar9[0x41] = '\0';
      pcVar9[0x42] = '\0';
      pcVar9[0x43] = '\0';
      pcVar9[0x44] = '\0';
      pcVar9[0x45] = '\0';
      pcVar9[0x46] = '\0';
      pcVar9[0x47] = '\0';
      *pcVar9 = -0x66;
      pcVar9[0x32] = -1;
      pcVar9[0x33] = -1;
      if ((int)uVar8 == 0) {
        *(char **)(pcVar9 + 8) = pcVar9 + 0x48;
        pcVar9[0x48] = '0';
        pcVar9[0x49] = '\0';
      }
      else {
        *(uint *)(pcVar9 + 4) = (uint)(local_44 == 0) * 0x10000000 + 0x10800400;
        *(uint *)(pcVar9 + 8) = local_44;
      }
      pcVar9[0x28] = '\x01';
      pcVar9[0x29] = '\0';
      pcVar9[0x2a] = '\0';
      pcVar9[0x2b] = '\0';
      pcVar9[1] = 'C';
      if (*(char **)(*(longlong *)(pbVar5 + 0x60) + 0x10) == (char *)0x0) {
        pcVar17 = (char *)0x0;
      }
      else {
        pcVar17 = FUN_14007fd20(lVar12,*(char **)(*(longlong *)(pbVar5 + 0x60) + 0x10),0,
                                (undefined8 *)0x0);
      }
      puVar10 = FUN_14005c270(param_1,0x34,pcVar17,pcVar9);
      pcVar17 = pcVar9;
    }
    lVar14 = *(longlong *)(pbVar5 + 0x60);
    if (*(char **)(lVar14 + 0x10) != (char *)0x0) {
      FUN_14004fd70(lVar12,*(char **)(lVar14 + 0x10));
      lVar14 = *(longlong *)(pbVar5 + 0x60);
    }
    *(undefined8 **)(lVar14 + 0x10) = puVar10;
    goto LAB_1400792d6;
  }
  local_44 = 0;
  uVar8 = FUN_14004f7b0(&DAT_1400ff6a3,&local_44);
  pcVar9 = (char *)FUN_14001cfd0(lVar12,(ulonglong)((int)uVar8 == 0) * 2 + 0x48);
  if (pcVar9 == (char *)0x0) {
    puVar10 = FUN_14001cfd0(*param_1,0x48);
    if (puVar10 != (undefined8 *)0x0) {
      *puVar10 = 0;
      puVar10[1] = 0;
      puVar10[6] = 0;
      puVar10[7] = 0;
      puVar10[4] = 0;
      puVar10[5] = 0;
      puVar10[2] = 0;
      puVar10[3] = 0;
      puVar10[8] = 0;
      *(undefined1 *)puVar10 = 0x93;
      *(undefined2 *)((longlong)puVar10 + 0x32) = 0xffff;
      goto LAB_14007929b;
    }
LAB_1400792cf:
    puVar10 = (undefined8 *)0x0;
  }
  else {
    pcVar9[0] = '\0';
    pcVar9[1] = '\0';
    pcVar9[2] = '\0';
    pcVar9[3] = '\0';
    pcVar9[4] = '\0';
    pcVar9[5] = '\0';
    pcVar9[6] = '\0';
    pcVar9[7] = '\0';
    pcVar9[8] = '\0';
    pcVar9[9] = '\0';
    pcVar9[10] = '\0';
    pcVar9[0xb] = '\0';
    pcVar9[0xc] = '\0';
    pcVar9[0xd] = '\0';
    pcVar9[0xe] = '\0';
    pcVar9[0xf] = '\0';
    pcVar9[0x30] = '\0';
    pcVar9[0x31] = '\0';
    pcVar9[0x32] = '\0';
    pcVar9[0x33] = '\0';
    pcVar9[0x34] = '\0';
    pcVar9[0x35] = '\0';
    pcVar9[0x36] = '\0';
    pcVar9[0x37] = '\0';
    pcVar9[0x38] = '\0';
    pcVar9[0x39] = '\0';
    pcVar9[0x3a] = '\0';
    pcVar9[0x3b] = '\0';
    pcVar9[0x3c] = '\0';
    pcVar9[0x3d] = '\0';
    pcVar9[0x3e] = '\0';
    pcVar9[0x3f] = '\0';
    pcVar9[0x20] = '\0';
    pcVar9[0x21] = '\0';
    pcVar9[0x22] = '\0';
    pcVar9[0x23] = '\0';
    pcVar9[0x24] = '\0';
    pcVar9[0x25] = '\0';
    pcVar9[0x26] = '\0';
    pcVar9[0x27] = '\0';
    pcVar9[0x28] = '\0';
    pcVar9[0x29] = '\0';
    pcVar9[0x2a] = '\0';
    pcVar9[0x2b] = '\0';
    pcVar9[0x2c] = '\0';
    pcVar9[0x2d] = '\0';
    pcVar9[0x2e] = '\0';
    pcVar9[0x2f] = '\0';
    pcVar9[0x10] = '\0';
    pcVar9[0x11] = '\0';
    pcVar9[0x12] = '\0';
    pcVar9[0x13] = '\0';
    pcVar9[0x14] = '\0';
    pcVar9[0x15] = '\0';
    pcVar9[0x16] = '\0';
    pcVar9[0x17] = '\0';
    pcVar9[0x18] = '\0';
    pcVar9[0x19] = '\0';
    pcVar9[0x1a] = '\0';
    pcVar9[0x1b] = '\0';
    pcVar9[0x1c] = '\0';
    pcVar9[0x1d] = '\0';
    pcVar9[0x1e] = '\0';
    pcVar9[0x1f] = '\0';
    pcVar9[0x40] = '\0';
    pcVar9[0x41] = '\0';
    pcVar9[0x42] = '\0';
    pcVar9[0x43] = '\0';
    pcVar9[0x44] = '\0';
    pcVar9[0x45] = '\0';
    pcVar9[0x46] = '\0';
    pcVar9[0x47] = '\0';
    *pcVar9 = -0x66;
    pcVar9[0x32] = -1;
    pcVar9[0x33] = -1;
    if ((int)uVar8 == 0) {
      *(char **)(pcVar9 + 8) = pcVar9 + 0x48;
      pcVar9[0x48] = '1';
      pcVar9[0x49] = '\0';
    }
    else {
      *(uint *)(pcVar9 + 4) = (uint)(local_44 == 0) * 0x10000000 + 0x10800400;
      *(uint *)(pcVar9 + 8) = local_44;
    }
    pcVar9[0x28] = '\x01';
    pcVar9[0x29] = '\0';
    pcVar9[0x2a] = '\0';
    pcVar9[0x2b] = '\0';
    puVar10 = FUN_14001cfd0(*param_1,0x48);
    if (puVar10 == (undefined8 *)0x0) {
      FUN_14004fd70(*param_1,pcVar9);
      goto LAB_1400792cf;
    }
    *puVar10 = 0;
    puVar10[1] = 0;
    puVar10[6] = 0;
    puVar10[7] = 0;
    puVar10[2] = 0;
    puVar10[3] = 0;
    puVar10[4] = 0;
    puVar10[5] = 0;
    puVar10[8] = 0;
    *(undefined1 *)puVar10 = 0x93;
    *(undefined2 *)((longlong)puVar10 + 0x32) = 0xffff;
    puVar10[2] = pcVar9;
    *(uint *)((longlong)puVar10 + 4) = *(uint *)(pcVar9 + 4) & 0x200104;
LAB_14007929b:
    FUN_1400bf660((longlong)puVar10);
    if (*(int *)(*param_1 + 0x94) < *(int *)(puVar10 + 5)) {
      FUN_1400117e0(param_1);
    }
  }
  *(undefined8 **)(pbVar5 + 0x60) = puVar10;
LAB_1400792d6:
  pbVar5[8] = 0;
  pbVar5[9] = 0;
  pbVar5[10] = 0;
  pbVar5[0xb] = 0;
  uVar11 = FUN_14005fa20((undefined **)param_1,pbVar5,local_70,(ulonglong)pcVar17);
  uVar6 = local_6c;
  if ((int)uVar11 == 0) {
    *(uint *)(param_2 + 0x2c) = local_6c;
    iVar7 = (int)plVar4[0x13];
    if (local_48 != 0) {
      if (*(char *)(*plVar4 + 99) == '\0') {
        iVar16 = iVar7 + -1;
        if (-1 < local_48) {
          iVar16 = local_48;
        }
        puVar15 = (undefined1 *)((longlong)iVar16 * 0x18 + plVar4[0x12]);
      }
      else {
        puVar15 = &DAT_14011eb68;
      }
      *(int *)(puVar15 + 8) = iVar7;
    }
    uVar3 = *(undefined4 *)(param_2 + 0x44);
    if (iVar7 < *(int *)((longlong)plVar4 + 0x9c)) {
      lVar14 = (longlong)iVar7;
      *(int *)(plVar4 + 0x13) = iVar7 + 1;
      lVar12 = plVar4[0x12];
      *(undefined4 *)(lVar12 + lVar14 * 0x18) = 0x42;
      *(undefined4 *)(lVar12 + 4 + lVar14 * 0x18) = uVar3;
      puVar10 = (undefined8 *)(lVar12 + 8 + lVar14 * 0x18);
      *puVar10 = 0;
      puVar10[1] = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar4,0x42,uVar3,0,0);
    }
    iVar7 = (int)plVar4[0x13] + -1;
    if (*(char *)(*plVar4 + 99) == '\0') {
      iVar16 = *(int *)(param_2 + 0x40) + -1;
      if (*(int *)(param_2 + 0x40) < 1) {
        iVar16 = iVar7;
      }
      puVar15 = (undefined1 *)((longlong)iVar16 * 0x18 + plVar4[0x12]);
    }
    else {
      puVar15 = &DAT_14011eb68;
    }
    *(int *)(puVar15 + 4) = iVar7;
    *(undefined1 *)((longlong)param_1 + 0x1f) = 0;
    *(undefined4 *)(param_1 + 5) = 0;
  }
  else {
    uVar6 = 0;
    if ((int)param_1[6] != 0) {
      param_2[2] = *param_2;
      *param_2 = -0x4b;
    }
  }
  return uVar6;
}

