
char * FUN_140068ef0(longlong *param_1,char *param_2,char *param_3)

{
  int *piVar1;
  int iVar2;
  longlong lVar3;
  char *pcVar4;
  int *piVar5;
  undefined8 uVar6;
  longlong lVar7;
  uint local_24;
  
  if (param_2 == (char *)0x0) {
    return param_3;
  }
  if (param_3 == (char *)0x0) {
    return param_2;
  }
  lVar3 = *param_1;
  if ((((*(uint *)(param_2 + 4) & 0x20000001) != 0x20000000) &&
      ((*(uint *)(param_3 + 4) & 0x20000001) != 0x20000000)) ||
     (1 < *(byte *)((longlong)param_1 + 0x10c))) {
    pcVar4 = (char *)FUN_14005c270(param_1,0x2c,param_2,param_3);
    return pcVar4;
  }
  piVar5 = (int *)param_1[0xb];
  if (piVar5 == (int *)0x0) {
    piVar5 = (int *)FUN_1400b0080(lVar3,param_2);
LAB_140068fb5:
    param_1[0xb] = (longlong)piVar5;
    if (piVar5 == (int *)0x0) {
      piVar5 = (int *)FUN_1400b0080(*param_1,param_3);
      goto LAB_14006900a;
    }
  }
  else {
    iVar2 = *piVar5;
    lVar7 = (longlong)iVar2;
    if (piVar5[1] <= iVar2) {
      piVar5 = FUN_1400b0150(lVar3,piVar5,param_2);
      goto LAB_140068fb5;
    }
    *piVar5 = iVar2 + 1;
    piVar1 = piVar5 + lVar7 * 8 + 4;
    piVar1[0] = 0;
    piVar1[1] = 0;
    piVar1[2] = 0;
    piVar1[3] = 0;
    (piVar5 + lVar7 * 8 + 8)[0] = 0;
    (piVar5 + lVar7 * 8 + 8)[1] = 0;
    *(char **)(piVar5 + lVar7 * 8 + 2) = param_2;
    param_1[0xb] = (longlong)piVar5;
  }
  iVar2 = *piVar5;
  lVar7 = (longlong)iVar2;
  if (iVar2 < piVar5[1]) {
    *piVar5 = iVar2 + 1;
    piVar1 = piVar5 + lVar7 * 8 + 4;
    piVar1[0] = 0;
    piVar1[1] = 0;
    piVar1[2] = 0;
    piVar1[3] = 0;
    (piVar5 + lVar7 * 8 + 8)[0] = 0;
    (piVar5 + lVar7 * 8 + 8)[1] = 0;
    *(char **)(piVar5 + lVar7 * 8 + 2) = param_3;
  }
  else {
    piVar5 = FUN_1400b0150(*param_1,piVar5,param_3);
  }
LAB_14006900a:
  param_1[0xb] = (longlong)piVar5;
  local_24 = 0;
  uVar6 = FUN_14004f7b0(&DAT_14010407a,&local_24);
  pcVar4 = (char *)FUN_14001cfd0(lVar3,(ulonglong)((int)uVar6 == 0) * 2 + 0x48);
  if (pcVar4 != (char *)0x0) {
    pcVar4[0] = '\0';
    pcVar4[1] = '\0';
    pcVar4[2] = '\0';
    pcVar4[3] = '\0';
    pcVar4[4] = '\0';
    pcVar4[5] = '\0';
    pcVar4[6] = '\0';
    pcVar4[7] = '\0';
    pcVar4[8] = '\0';
    pcVar4[9] = '\0';
    pcVar4[10] = '\0';
    pcVar4[0xb] = '\0';
    pcVar4[0xc] = '\0';
    pcVar4[0xd] = '\0';
    pcVar4[0xe] = '\0';
    pcVar4[0xf] = '\0';
    pcVar4[0x30] = '\0';
    pcVar4[0x31] = '\0';
    pcVar4[0x32] = '\0';
    pcVar4[0x33] = '\0';
    pcVar4[0x34] = '\0';
    pcVar4[0x35] = '\0';
    pcVar4[0x36] = '\0';
    pcVar4[0x37] = '\0';
    pcVar4[0x38] = '\0';
    pcVar4[0x39] = '\0';
    pcVar4[0x3a] = '\0';
    pcVar4[0x3b] = '\0';
    pcVar4[0x3c] = '\0';
    pcVar4[0x3d] = '\0';
    pcVar4[0x3e] = '\0';
    pcVar4[0x3f] = '\0';
    pcVar4[0x20] = '\0';
    pcVar4[0x21] = '\0';
    pcVar4[0x22] = '\0';
    pcVar4[0x23] = '\0';
    pcVar4[0x24] = '\0';
    pcVar4[0x25] = '\0';
    pcVar4[0x26] = '\0';
    pcVar4[0x27] = '\0';
    pcVar4[0x28] = '\0';
    pcVar4[0x29] = '\0';
    pcVar4[0x2a] = '\0';
    pcVar4[0x2b] = '\0';
    pcVar4[0x2c] = '\0';
    pcVar4[0x2d] = '\0';
    pcVar4[0x2e] = '\0';
    pcVar4[0x2f] = '\0';
    pcVar4[0x10] = '\0';
    pcVar4[0x11] = '\0';
    pcVar4[0x12] = '\0';
    pcVar4[0x13] = '\0';
    pcVar4[0x14] = '\0';
    pcVar4[0x15] = '\0';
    pcVar4[0x16] = '\0';
    pcVar4[0x17] = '\0';
    pcVar4[0x18] = '\0';
    pcVar4[0x19] = '\0';
    pcVar4[0x1a] = '\0';
    pcVar4[0x1b] = '\0';
    pcVar4[0x1c] = '\0';
    pcVar4[0x1d] = '\0';
    pcVar4[0x1e] = '\0';
    pcVar4[0x1f] = '\0';
    pcVar4[0x40] = '\0';
    pcVar4[0x41] = '\0';
    pcVar4[0x42] = '\0';
    pcVar4[0x43] = '\0';
    pcVar4[0x44] = '\0';
    pcVar4[0x45] = '\0';
    pcVar4[0x46] = '\0';
    pcVar4[0x47] = '\0';
    *pcVar4 = -0x66;
    pcVar4[0x32] = -1;
    pcVar4[0x33] = -1;
    if ((int)uVar6 == 0) {
      *(char **)(pcVar4 + 8) = pcVar4 + 0x48;
      pcVar4[0x48] = '0';
      pcVar4[0x49] = '\0';
    }
    else {
      *(uint *)(pcVar4 + 4) = (uint)(local_24 == 0) * 0x10000000 + 0x10800400;
      *(uint *)(pcVar4 + 8) = local_24;
    }
    pcVar4[0x28] = '\x01';
    pcVar4[0x29] = '\0';
    pcVar4[0x2a] = '\0';
    pcVar4[0x2b] = '\0';
  }
  return pcVar4;
}

