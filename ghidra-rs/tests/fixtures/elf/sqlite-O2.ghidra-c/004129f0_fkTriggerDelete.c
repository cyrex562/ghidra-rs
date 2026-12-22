
void fkTriggerDelete(undefined8 param_1,long param_2)

{
  long lVar1;
  
  if (param_2 == 0) {
    return;
  }
  lVar1 = *(long *)(param_2 + 0x38);
  if (*(long *)(lVar1 + 0x28) != 0) {
    sqlite3ExprDeleteNN();
  }
  if (*(long *)(lVar1 + 0x30) != 0) {
    exprListDeleteNN(param_1);
  }
  if (*(long *)(lVar1 + 0x10) != 0) {
    clearSelect(param_1,*(long *)(lVar1 + 0x10),1);
  }
  if (*(long *)(param_2 + 0x18) != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

