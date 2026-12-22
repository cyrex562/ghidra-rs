
void sqlite3WithDelete_part_0(undefined8 param_1,int *param_2)

{
  long *plVar1;
  int iVar2;
  
  if (0 < *param_2) {
    plVar1 = (long *)(param_2 + 4);
    iVar2 = 0;
    do {
      if (plVar1[1] != 0) {
        exprListDeleteNN(param_1);
      }
      if (plVar1[2] != 0) {
        clearSelect(param_1,plVar1[2],1);
      }
      if (*plVar1 != 0) {
        sqlite3DbFreeNN(param_1);
      }
      iVar2 = iVar2 + 1;
      plVar1 = plVar1 + 6;
    } while (iVar2 < *param_2);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

