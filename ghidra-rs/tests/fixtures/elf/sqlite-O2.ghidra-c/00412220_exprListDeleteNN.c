
void exprListDeleteNN(undefined8 param_1,int *param_2)

{
  long *plVar1;
  int iVar2;
  
  plVar1 = (long *)(param_2 + 2);
  iVar2 = *param_2;
  do {
    if (*plVar1 != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (plVar1[1] != 0) {
      sqlite3DbFreeNN(param_1);
    }
    iVar2 = iVar2 + -1;
    plVar1 = plVar1 + 3;
  } while (0 < iVar2);
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

