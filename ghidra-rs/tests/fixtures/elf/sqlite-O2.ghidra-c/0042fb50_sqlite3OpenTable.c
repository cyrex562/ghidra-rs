
void sqlite3OpenTable(long *param_1,undefined4 param_2,int param_3,undefined8 *param_4,int param_5)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  code *pcVar5;
  int *piVar6;
  
  lVar2 = param_1[2];
  if ((param_3 == 1) ||
     (*(char *)(*(long *)((long)param_3 * 0x20 + *(long *)(*param_1 + 0x20) + 8) + 0x11) == '\0')) {
    bVar1 = *(byte *)(param_4 + 6);
  }
  else {
    lockTable(param_1,param_3,*(undefined4 *)(param_4 + 5),param_5 == 0x65,*param_4);
    bVar1 = *(byte *)(param_4 + 6);
  }
  if ((bVar1 & 0x80) == 0) {
    sqlite3VdbeAddOp4Int
              (lVar2,param_5,param_2,*(undefined4 *)(param_4 + 5),param_3,
               (int)*(short *)(param_4 + 7));
    return;
  }
  lVar3 = param_4[2];
  while( true ) {
    if (lVar3 == 0) {
                    /* WARNING: Does not return */
      pcVar5 = (code *)invalidInstructionException();
      (*pcVar5)();
    }
    if ((*(byte *)(lVar3 + 99) & 3) == 2) break;
    lVar3 = *(long *)(lVar3 + 0x28);
  }
  sqlite3VdbeAddOp3(lVar2,param_5,param_2,*(undefined4 *)(lVar3 + 0x58),param_3);
  plVar4 = (long *)param_1[2];
  piVar6 = (int *)sqlite3KeyInfoOfIndex(param_1,lVar3);
  if (piVar6 != (int *)0x0) {
    if (*(char *)(*plVar4 + 99) == '\0') {
      lVar3 = plVar4[0x12];
      lVar2 = (long)(int)plVar4[0x13] * 3 + -3;
      *(undefined1 *)(lVar3 + 1 + lVar2 * 8) = 0xf7;
      *(int **)(lVar3 + 0x10 + lVar2 * 8) = piVar6;
    }
    else if ((*(long *)(*plVar4 + 0x2f8) == 0) && (*piVar6 = *piVar6 + -1, *piVar6 == 0)) {
      sqlite3DbFreeNN(*(undefined8 *)(piVar6 + 4),piVar6);
      return;
    }
  }
  return;
}

