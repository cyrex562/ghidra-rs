
void sqlite3VdbeSetP4KeyInfo(long param_1)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  int *piVar4;
  
  plVar2 = *(long **)(param_1 + 0x10);
  piVar4 = (int *)sqlite3KeyInfoOfIndex();
  if (piVar4 != (int *)0x0) {
    if (*(char *)(*plVar2 + 99) == '\0') {
      lVar1 = (long)(int)plVar2[0x13] * 3 + -3;
      lVar3 = plVar2[0x12];
      *(undefined1 *)(lVar3 + 1 + lVar1 * 8) = 0xf7;
      *(int **)(lVar3 + 0x10 + lVar1 * 8) = piVar4;
    }
    else if ((*(long *)(*plVar2 + 0x2f8) == 0) && (*piVar4 = *piVar4 + -1, *piVar4 == 0)) {
      sqlite3DbFreeNN(*(undefined8 *)(piVar4 + 4),piVar4);
      return;
    }
  }
  return;
}

