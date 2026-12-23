
char * FUN_1400407b0(longlong *param_1,int param_2,int param_3,char param_4,char param_5)

{
  longlong lVar1;
  undefined8 *puVar2;
  int iVar3;
  char *pcVar4;
  longlong lVar5;
  int iVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  
  lVar9 = param_1[0xe];
  lVar8 = (longlong)param_2;
  if (0 < param_2) {
    lVar9 = lVar9 + ((int)param_1[5] - lVar8) * 0x38;
  }
  lVar10 = (longlong)param_3;
  lVar1 = lVar10 * 8 + 0x80;
  lVar7 = lVar10 * 8 + 0x1a8;
  if (param_5 != '\0') {
    lVar7 = lVar1;
  }
  lVar5 = param_1[0x10];
  pcVar4 = *(char **)(lVar5 + lVar8 * 8);
  if (pcVar4 != (char *)0x0) {
    FUN_140031940(param_1,pcVar4);
    lVar5 = param_1[0x10];
    *(undefined8 *)(lVar5 + lVar8 * 8) = 0;
  }
  iVar6 = (int)lVar7;
  if (iVar6 <= *(int *)(lVar9 + 0x20)) {
    pcVar4 = *(char **)(lVar9 + 0x18);
    goto LAB_1400408ea;
  }
  if (0 < *(int *)(lVar9 + 0x20)) {
    puVar2 = *(undefined8 **)(lVar9 + 0x18);
    lVar7 = *(longlong *)(lVar9 + 0x28);
    if (lVar7 == 0) {
LAB_140040882:
      if (puVar2 != (undefined8 *)0x0) {
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(puVar2);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar2);
      }
    }
    else if (*(longlong *)(lVar7 + 0x300) == 0) {
      if (*(undefined8 **)(lVar7 + 0x1f0) <= puVar2) goto LAB_140040882;
      if (puVar2 < *(undefined8 **)(lVar7 + 0x1e0)) {
        if (puVar2 < *(undefined8 **)(lVar7 + 0x1e8)) goto LAB_140040882;
        *puVar2 = *(undefined8 *)(lVar7 + 0x1c8);
        *(undefined8 **)(lVar7 + 0x1c8) = puVar2;
      }
      else {
        *puVar2 = *(undefined8 *)(lVar7 + 0x1d8);
        *(undefined8 **)(lVar7 + 0x1d8) = puVar2;
      }
    }
    else {
      FUN_14001cf80(lVar7,(ulonglong)puVar2);
    }
  }
  if (*(longlong *)(lVar9 + 0x28) == 0) {
    pcVar4 = (char *)FUN_140002c10((longlong)iVar6);
  }
  else {
    pcVar4 = (char *)FUN_14001cfd0(*(longlong *)(lVar9 + 0x28),(longlong)iVar6);
  }
  *(char **)(lVar9 + 0x18) = pcVar4;
  *(char **)(lVar9 + 0x10) = pcVar4;
  if (pcVar4 == (char *)0x0) {
    *(undefined4 *)(lVar9 + 0x20) = 0;
    return (char *)0x0;
  }
  *(int *)(lVar9 + 0x20) = iVar6;
  lVar5 = param_1[0x10];
LAB_1400408ea:
  *(char **)(lVar5 + lVar8 * 8) = pcVar4;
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
  *pcVar4 = param_5;
  pcVar4[1] = param_4;
  *(short *)(pcVar4 + 0x50) = (short)param_3;
  *(char **)(pcVar4 + 0x60) = pcVar4 + lVar10 * 4 + 0x78;
  if (param_5 == '\0') {
    lVar9 = *(longlong *)(lVar9 + 0x10);
    *(longlong *)(pcVar4 + 0x38) = lVar9 + lVar1;
    puVar2 = (undefined8 *)(lVar9 + 0x10 + lVar1);
    *puVar2 = 0;
    puVar2[1] = 0;
    *(undefined8 *)(lVar9 + lVar1) = 0;
    ((undefined8 *)(lVar9 + lVar1))[1] = 0;
  }
  return pcVar4;
}

