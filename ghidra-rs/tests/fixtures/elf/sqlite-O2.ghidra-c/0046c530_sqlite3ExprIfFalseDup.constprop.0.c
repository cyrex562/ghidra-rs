
void sqlite3ExprIfFalseDup_constprop_0(long *param_1,long param_2,undefined4 param_3)

{
  long lVar1;
  long lVar2;
  
  lVar1 = *param_1;
  if (param_2 == 0) {
    if (*(char *)(lVar1 + 99) == '\0') {
      sqlite3ExprIfFalse();
      return;
    }
  }
  else {
    lVar2 = exprDup(lVar1,param_2,0,0);
    if (*(char *)(lVar1 + 99) == '\0') {
      sqlite3ExprIfFalse(param_1,lVar2,param_3,0x10);
    }
    if (lVar2 != 0) {
      sqlite3ExprDeleteNN(lVar1,lVar2);
      return;
    }
  }
  return;
}

