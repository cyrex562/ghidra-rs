
void upsertDelete(undefined8 param_1,long *param_2)

{
  long *plVar1;
  
  do {
    plVar1 = (long *)param_2[4];
    if (*param_2 != 0) {
      exprListDeleteNN(param_1);
    }
    if (param_2[1] != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (param_2[2] != 0) {
      exprListDeleteNN(param_1);
    }
    if (param_2[3] != 0) {
      sqlite3ExprDeleteNN(param_1);
    }
    if (param_2[6] != 0) {
      sqlite3DbFreeNN(param_1);
    }
    sqlite3DbFreeNN(param_1,param_2);
    param_2 = plVar1;
  } while (plVar1 != (long *)0x0);
  return;
}

