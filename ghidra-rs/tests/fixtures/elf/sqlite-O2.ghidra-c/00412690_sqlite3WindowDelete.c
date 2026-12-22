
void sqlite3WindowDelete(undefined8 param_1,long *param_2)

{
  long *plVar1;
  long lVar2;
  
  if (param_2 == (long *)0x0) {
    return;
  }
  plVar1 = (long *)param_2[7];
  if (plVar1 != (long *)0x0) {
    lVar2 = param_2[8];
    *plVar1 = lVar2;
    if (lVar2 != 0) {
      *(long **)(lVar2 + 0x38) = plVar1;
    }
    param_2[7] = 0;
  }
  if (param_2[9] != 0) {
    sqlite3ExprDeleteNN();
  }
  if (param_2[2] != 0) {
    exprListDeleteNN(param_1);
  }
  if (param_2[3] != 0) {
    exprListDeleteNN(param_1);
  }
  if (param_2[6] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  if (param_2[5] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  if (*param_2 != 0) {
    sqlite3DbFreeNN(param_1);
  }
  if (param_2[1] != 0) {
    sqlite3DbFreeNN(param_1);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

