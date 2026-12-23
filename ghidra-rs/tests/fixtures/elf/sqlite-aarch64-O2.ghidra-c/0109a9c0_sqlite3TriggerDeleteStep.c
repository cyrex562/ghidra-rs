
long sqlite3TriggerDeleteStep(undefined8 *param_1,undefined8 param_2,long param_3)

{
  long lVar1;
  long lVar2;
  undefined8 uVar3;
  
  uVar3 = *param_1;
  lVar1 = triggerStepAllocate(param_1,0x7f,param_2);
  if (lVar1 != 0) {
    if (*(byte *)((long)param_1 + 0x10c) < 2) {
      if (param_3 == 0) {
        lVar2 = 0;
      }
      else {
        lVar2 = exprDup(uVar3,param_3,1,0);
      }
    }
    else {
      lVar2 = param_3;
      param_3 = 0;
    }
    *(long *)(lVar1 + 0x28) = lVar2;
    *(undefined1 *)(lVar1 + 1) = 0xb;
  }
  if (param_3 != 0) {
    sqlite3ExprDeleteNN(uVar3,param_3);
  }
  return lVar1;
}

