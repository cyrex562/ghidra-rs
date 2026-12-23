
byte * FUN_14009a5a0(undefined8 *param_1,byte *param_2)

{
  char cVar1;
  int *piVar2;
  longlong *plVar3;
  byte *pbVar4;
  undefined8 *puVar5;
  char cVar6;
  char *pcVar7;
  char *pcVar8;
  longlong lVar9;
  int *piVar10;
  longlong lVar11;
  char local_88 [16];
  char *local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  longlong lStack_60;
  undefined8 local_58;
  undefined8 uStack_50;
  undefined8 local_48;
  
  if (param_2 == (byte *)0x0) {
    return (byte *)0x0;
  }
  if (((*(uint *)(param_2 + 4) & 1) != 0) && (*(int *)(param_2 + 0x34) == *(int *)(param_1 + 1))) {
    *(undefined4 *)(param_2 + 0x34) = *(undefined4 *)((longlong)param_1 + 0xc);
  }
  if (*param_2 == 0xb2) {
    if (*(int *)(param_2 + 0x2c) == *(int *)(param_1 + 1)) {
      *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)((longlong)param_1 + 0xc);
    }
LAB_14009a6d7:
    pbVar4 = FUN_14009a5a0(param_1,*(byte **)(param_2 + 0x10));
    *(byte **)(param_2 + 0x10) = pbVar4;
    pbVar4 = FUN_14009a5a0(param_1,*(byte **)(param_2 + 0x18));
    *(byte **)(param_2 + 0x18) = pbVar4;
    piVar2 = *(int **)(param_2 + 0x20);
    if ((param_2[5] & 8) == 0) {
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        piVar10 = piVar2 + 2;
        lVar11 = 0;
        do {
          pbVar4 = FUN_14009a5a0(param_1,*(byte **)piVar10);
          *(byte **)piVar10 = pbVar4;
          lVar11 = lVar11 + 1;
          piVar10 = piVar10 + 8;
        } while (lVar11 < *piVar2);
      }
    }
    else {
      FUN_14009a260(param_1,(longlong)piVar2,1);
    }
    if ((param_2[7] & 1) != 0) {
      lVar11 = *(longlong *)(param_2 + 0x40);
      pbVar4 = FUN_14009a5a0(param_1,*(byte **)(lVar11 + 0x48));
      *(byte **)(lVar11 + 0x48) = pbVar4;
      piVar2 = *(int **)(lVar11 + 0x10);
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        piVar10 = piVar2 + 2;
        lVar9 = 0;
        do {
          pbVar4 = FUN_14009a5a0(param_1,*(byte **)piVar10);
          *(byte **)piVar10 = pbVar4;
          lVar9 = lVar9 + 1;
          piVar10 = piVar10 + 8;
        } while (lVar9 < *piVar2);
      }
      piVar2 = *(int **)(lVar11 + 0x18);
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        piVar10 = piVar2 + 2;
        lVar11 = 0;
        do {
          pbVar4 = FUN_14009a5a0(param_1,*(byte **)piVar10);
          *(byte **)piVar10 = pbVar4;
          lVar11 = lVar11 + 1;
          piVar10 = piVar10 + 8;
        } while (lVar11 < *piVar2);
      }
    }
    return param_2;
  }
  if (((*param_2 != 0xa6) || ((*(uint *)(param_2 + 4) & 8) != 0)) ||
     (*(int *)(param_2 + 0x2c) != *(int *)(param_1 + 1))) goto LAB_14009a6d7;
  pcVar8 = *(char **)(param_1[3] + 8 + (longlong)*(short *)(param_2 + 0x30) * 0x20);
  cVar1 = *pcVar8;
  cVar6 = cVar1;
  if (cVar1 == -0x51) {
    cVar6 = pcVar8[2];
  }
  pcVar7 = pcVar8;
  if (cVar6 != -0x50) {
    if (cVar6 != -0x77) goto LAB_14009a649;
    pcVar7 = *(char **)(pcVar8 + 0x20);
  }
  if (1 < **(int **)(pcVar7 + 0x20)) {
    plVar3 = (longlong *)*param_1;
    if ((pcVar8[5] & 8U) == 0) {
      FUN_1400117e0(plVar3);
      return param_2;
    }
    if ((int)plVar3[6] == 0) {
      FUN_1400117e0(plVar3);
      return param_2;
    }
    return param_2;
  }
LAB_14009a649:
  lVar11 = *(longlong *)*param_1;
  pcVar7 = pcVar8;
  if ((cVar1 != -0x5a) && (*(int *)(param_1 + 2) != 0)) {
    local_88[8] = '\0';
    local_88[9] = '\0';
    local_88[10] = '\0';
    local_88[0xb] = '\0';
    local_88[0xc] = '\0';
    local_88[0xd] = '\0';
    local_88[0xe] = '\0';
    local_88[0xf] = '\0';
    uStack_70 = 0;
    local_58 = 0;
    uStack_50 = 0;
    local_68 = 0;
    local_48 = 0;
    lStack_60 = (ulonglong)*(uint *)((longlong)param_1 + 0xc) << 0x20;
    local_88[0] = -0x4e;
    local_88[1] = '\0';
    local_88[2] = '\0';
    local_88[3] = '\0';
    local_88[4] = '\0';
    local_88[5] = '\0';
    local_88[6] = '\x02';
    local_88[7] = '\0';
    pcVar7 = local_88;
    local_78 = pcVar8;
  }
  pbVar4 = (byte *)FUN_14007fd20(lVar11,pcVar7,0,(undefined8 *)0x0);
  if (*(char *)(lVar11 + 99) != '\0') {
    if (pbVar4 == (byte *)0x0) {
      return param_2;
    }
    FUN_14004fd70(lVar11,(char *)pbVar4);
    return param_2;
  }
  if (*(int *)(param_1 + 2) != 0) {
    pbVar4[6] = pbVar4[6] | 0x10;
  }
  if ((param_2[4] & 1) != 0) {
    FUN_140089db0((char *)pbVar4,*(undefined4 *)(param_2 + 0x34));
  }
  FUN_14004fd70(lVar11,(char *)param_2);
  if ((*pbVar4 != 0x70) && (*pbVar4 != 0xa6)) {
    puVar5 = FUN_140055ee0((ulonglong *)*param_1,pbVar4);
    if (puVar5 == (undefined8 *)0x0) {
      pcVar8 = "BINARY";
    }
    else {
      pcVar8 = (char *)*puVar5;
    }
    pbVar4 = (byte *)FUN_140086120((longlong *)*param_1,(undefined8 *)pbVar4,(undefined8 *)pcVar8);
  }
  pbVar4[5] = pbVar4[5] & 0xfe;
  return pbVar4;
}

