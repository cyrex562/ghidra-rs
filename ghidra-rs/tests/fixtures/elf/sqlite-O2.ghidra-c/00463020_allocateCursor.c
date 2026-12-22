
void allocateCursor(long param_1,int param_2,int param_3,char param_4,char param_5)

{
  long lVar1;
  undefined1 (*pauVar2) [16];
  long lVar3;
  char *pcVar4;
  long lVar5;
  int iVar6;
  long lVar7;
  long lVar8;
  
  lVar7 = *(long *)(param_1 + 0x70);
  if (0 < param_2) {
    lVar7 = lVar7 + (long)(*(int *)(param_1 + 0x28) - param_2) * 0x38;
  }
  lVar8 = (long)param_2;
  lVar5 = *(long *)(param_1 + 0x80);
  lVar1 = (long)param_3 + 0xf;
  iVar6 = (int)lVar1 * 8;
  if (param_5 == '\0') {
    iVar6 = iVar6 + 0x128;
  }
  lVar3 = *(long *)(lVar5 + lVar8 * 8);
  if (lVar3 != 0) {
    sqlite3VdbeFreeCursor(param_1,lVar3);
    lVar5 = *(long *)(param_1 + 0x80);
    *(undefined8 *)(lVar5 + lVar8 * 8) = 0;
  }
  if (*(int *)(lVar7 + 0x20) < iVar6) {
    if (0 < *(int *)(lVar7 + 0x20)) {
      sqlite3DbFreeNN(*(undefined8 *)(lVar7 + 0x28),*(undefined8 *)(lVar7 + 0x18));
    }
    if (*(long *)(lVar7 + 0x28) == 0) {
      pcVar4 = (char *)sqlite3Malloc((long)iVar6);
    }
    else {
      pcVar4 = (char *)sqlite3DbMallocRawNN();
    }
    *(char **)(lVar7 + 0x10) = pcVar4;
    *(char **)(lVar7 + 0x18) = pcVar4;
    if (pcVar4 == (char *)0x0) {
      *(undefined4 *)(lVar7 + 0x20) = 0;
      return;
    }
    *(int *)(lVar7 + 0x20) = iVar6;
    lVar5 = *(long *)(param_1 + 0x80);
  }
  else {
    pcVar4 = *(char **)(lVar7 + 0x18);
  }
  *(char **)(lVar5 + lVar8 * 8) = pcVar4;
  *(undefined1 (*) [16])(pcVar4 + 0x12) = (undefined1  [16])0x0;
  *pcVar4 = param_5;
  pcVar4[0x20] = '\0';
  pcVar4[0x21] = '\0';
  pcVar4[0x22] = '\0';
  pcVar4[0x23] = '\0';
  pcVar4[0x24] = '\0';
  pcVar4[0x25] = '\0';
  pcVar4[0x26] = '\0';
  pcVar4[0x27] = '\0';
  pcVar4[1] = param_4;
  *(short *)(pcVar4 + 0x48) = (short)param_3;
  *(char **)(pcVar4 + 0x58) = pcVar4 + (long)param_3 * 4 + 0x70;
  *(undefined1 (*) [16])(pcVar4 + 2) = (undefined1  [16])0x0;
  if (param_5 == '\0') {
    pauVar2 = (undefined1 (*) [16])(*(long *)(lVar7 + 0x10) + lVar1 * 8);
    *(undefined1 (**) [16])(pcVar4 + 0x30) = pauVar2;
    *pauVar2 = (undefined1  [16])0x0;
    pauVar2[1] = (undefined1  [16])0x0;
    return;
  }
  return;
}

