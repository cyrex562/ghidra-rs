
void sqlite3ExprCodeCopy(long *param_1,long param_2,undefined4 param_3)

{
  long lVar1;
  long lVar2;
  
  lVar1 = *param_1;
  if (param_2 == 0) {
    if ((*(char *)(lVar1 + 99) == '\0') && (param_1[2] != 0)) {
      sqlite3ExprCode_part_0();
      return;
    }
  }
  else {
    lVar2 = exprDup(lVar1,param_2,0,0);
    if ((*(char *)(lVar1 + 99) == '\0') && (param_1[2] != 0)) {
      sqlite3ExprCode_part_0(param_1,lVar2,param_3);
    }
    if (lVar2 != 0) {
      sqlite3ExprDeleteNN(lVar1,lVar2);
      return;
    }
  }
  return;
}

