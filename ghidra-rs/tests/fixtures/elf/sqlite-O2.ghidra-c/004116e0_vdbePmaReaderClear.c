
void vdbePmaReaderClear(undefined1 (*param_1) [16])

{
  long lVar1;
  int *piVar2;
  long lVar3;
  long lVar4;
  
  sqlite3_free(*(undefined8 *)param_1[2]);
  sqlite3_free(*(undefined8 *)param_1[3]);
  if (*(long *)param_1[4] != 0) {
    (**(code **)(**(long **)(param_1[1] + 8) + 0x90))(*(long **)(param_1[1] + 8),0);
  }
  lVar1 = *(long *)(param_1[4] + 8);
  if (lVar1 != 0) {
    piVar2 = *(int **)(lVar1 + 8);
    if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
      lVar3 = 0;
      do {
        lVar4 = lVar3 + 1;
        vdbePmaReaderClear(lVar3 * 0x50 + *(long *)(piVar2 + 6));
        lVar3 = lVar4;
      } while ((int)lVar4 < *piVar2);
    }
    sqlite3_free(piVar2);
    sqlite3_free(lVar1);
  }
  *param_1 = (undefined1  [16])0x0;
  param_1[1] = (undefined1  [16])0x0;
  param_1[2] = (undefined1  [16])0x0;
  param_1[3] = (undefined1  [16])0x0;
  param_1[4] = (undefined1  [16])0x0;
  return;
}

