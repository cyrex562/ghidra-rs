
void allocateCursor(long param_1,int param_2,uint param_3,char param_4,char param_5)

{
  long lVar1;
  int iVar2;
  char *pcVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  long lVar7;
  int iVar8;
  
  lVar7 = *(long *)(param_1 + 0x70);
  if (0 < param_2) {
    lVar7 = lVar7 + (long)(*(int *)(param_1 + 0x28) - param_2) * 0x38;
  }
  lVar4 = *(long *)(param_1 + 0x80);
  lVar1 = (-(ulong)(param_3 >> 0x1f) & 0xfffffff800000000 | (ulong)param_3 << 3) + 0x78;
  iVar8 = 0x128;
  if (param_5 != '\0') {
    iVar8 = 0;
  }
  iVar8 = iVar8 + (int)lVar1;
  if (*(long *)(lVar4 + (long)param_2 * 8) != 0) {
    sqlite3VdbeFreeCursor(param_1);
    lVar4 = *(long *)(param_1 + 0x80);
    *(undefined8 *)(lVar4 + (long)param_2 * 8) = 0;
  }
  if (iVar8 <= *(int *)(lVar7 + 0x20)) {
    pcVar3 = *(char **)(lVar7 + 0x18);
    goto LAB_0106e2c0;
  }
  if (0 < *(int *)(lVar7 + 0x20)) {
    lVar4 = *(long *)(lVar7 + 0x28);
    puVar6 = *(undefined8 **)(lVar7 + 0x18);
    if (lVar4 == 0) {
LAB_0106e250:
      if (puVar6 != (undefined8 *)0x0) {
        if (sqlite3Config != 0) {
          iVar2 = (*DAT_01118580)(puVar6);
          sqlite3Stat = sqlite3Stat - iVar2;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar6);
      }
    }
    else if (*(long *)(lVar4 + 0x2f8) == 0) {
      if (*(undefined8 **)(lVar4 + 0x1e8) <= puVar6) goto LAB_0106e250;
      if (puVar6 < *(undefined8 **)(lVar4 + 0x1d8)) {
        if (puVar6 < *(undefined8 **)(lVar4 + 0x1e0)) goto LAB_0106e250;
        uVar5 = *(undefined8 *)(lVar4 + 0x1c0);
        *(undefined8 **)(lVar4 + 0x1c0) = puVar6;
        *puVar6 = uVar5;
      }
      else {
        uVar5 = *(undefined8 *)(lVar4 + 0x1d0);
        *(undefined8 **)(lVar4 + 0x1d0) = puVar6;
        *puVar6 = uVar5;
      }
    }
    else {
      measureAllocationSize(lVar4,puVar6);
    }
  }
  if (*(long *)(lVar7 + 0x28) == 0) {
    pcVar3 = (char *)sqlite3Malloc((long)iVar8);
    *(char **)(lVar7 + 0x10) = pcVar3;
    *(char **)(lVar7 + 0x18) = pcVar3;
  }
  else {
    pcVar3 = (char *)sqlite3DbMallocRawNN();
    *(char **)(lVar7 + 0x10) = pcVar3;
    *(char **)(lVar7 + 0x18) = pcVar3;
  }
  if (pcVar3 == (char *)0x0) {
    *(undefined4 *)(lVar7 + 0x20) = 0;
    return;
  }
  lVar4 = *(long *)(param_1 + 0x80);
  *(int *)(lVar7 + 0x20) = iVar8;
LAB_0106e2c0:
  *(char **)(lVar4 + (long)param_2 * 8) = pcVar3;
  pcVar3[0x20] = '\0';
  pcVar3[0x21] = '\0';
  pcVar3[0x22] = '\0';
  pcVar3[0x23] = '\0';
  pcVar3[0x24] = '\0';
  pcVar3[0x25] = '\0';
  pcVar3[0x26] = '\0';
  pcVar3[0x27] = '\0';
  *(short *)(pcVar3 + 0x48) = (short)param_3;
  pcVar3[8] = '\0';
  pcVar3[9] = '\0';
  pcVar3[10] = '\0';
  pcVar3[0xb] = '\0';
  pcVar3[0xc] = '\0';
  pcVar3[0xd] = '\0';
  pcVar3[0xe] = '\0';
  pcVar3[0xf] = '\0';
  pcVar3[0] = '\0';
  pcVar3[1] = '\0';
  pcVar3[2] = '\0';
  pcVar3[3] = '\0';
  pcVar3[4] = '\0';
  pcVar3[5] = '\0';
  pcVar3[6] = '\0';
  pcVar3[7] = '\0';
  pcVar3[0x18] = '\0';
  pcVar3[0x19] = '\0';
  pcVar3[0x1a] = '\0';
  pcVar3[0x1b] = '\0';
  pcVar3[0x1c] = '\0';
  pcVar3[0x1d] = '\0';
  pcVar3[0x1e] = '\0';
  pcVar3[0x1f] = '\0';
  pcVar3[0x10] = '\0';
  pcVar3[0x11] = '\0';
  pcVar3[0x12] = '\0';
  pcVar3[0x13] = '\0';
  pcVar3[0x14] = '\0';
  pcVar3[0x15] = '\0';
  pcVar3[0x16] = '\0';
  pcVar3[0x17] = '\0';
  *pcVar3 = param_5;
  pcVar3[1] = param_4;
  *(char **)(pcVar3 + 0x58) = pcVar3 + (long)(int)param_3 * 4 + 0x70;
  if (param_5 == '\0') {
    puVar6 = (undefined8 *)(*(long *)(lVar7 + 0x10) + lVar1);
    *(undefined8 **)(pcVar3 + 0x30) = puVar6;
    puVar6[1] = 0;
    *puVar6 = 0;
    puVar6[3] = 0;
    puVar6[2] = 0;
  }
  return;
}

