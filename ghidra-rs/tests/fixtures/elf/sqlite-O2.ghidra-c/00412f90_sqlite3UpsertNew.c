
long * sqlite3UpsertNew(undefined8 param_1,long param_2,long param_3,long param_4,long param_5,
                       long param_6)

{
  long *plVar1;
  
  plVar1 = (long *)sqlite3DbMallocZero(param_1,0x58);
  if (plVar1 == (long *)0x0) {
    if (param_2 != 0) {
      exprListDeleteNN(param_1,param_2);
    }
    if (param_3 != 0) {
      sqlite3ExprDeleteNN(param_1,param_3);
    }
    if (param_4 != 0) {
      exprListDeleteNN(param_1,param_4);
    }
    if (param_5 != 0) {
      sqlite3ExprDeleteNN(param_1,param_5);
    }
    if (param_6 != 0) {
      upsertDelete(param_1,param_6);
    }
  }
  else {
    *plVar1 = param_2;
    plVar1[1] = param_3;
    plVar1[2] = param_4;
    plVar1[3] = param_5;
    plVar1[4] = param_6;
    *(bool *)(plVar1 + 5) = param_4 != 0;
  }
  return plVar1;
}

