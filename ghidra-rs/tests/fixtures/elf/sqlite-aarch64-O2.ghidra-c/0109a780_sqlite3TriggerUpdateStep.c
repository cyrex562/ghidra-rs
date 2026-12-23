
long sqlite3TriggerUpdateStep
               (undefined8 *param_1,undefined8 param_2,undefined8 param_3,long param_4,long param_5,
               undefined1 param_6,undefined8 param_7,undefined8 param_8)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  
  uVar3 = *param_1;
  lVar1 = triggerStepAllocate(param_1,0x80,param_2,param_7,param_8);
  if (lVar1 != 0) {
    if (*(byte *)((long)param_1 + 0x10c) < 2) {
      uVar2 = sqlite3ExprListDup(uVar3,param_4,1);
      *(undefined8 *)(lVar1 + 0x30) = uVar2;
      if (param_5 == 0) {
        uVar2 = 0;
      }
      else {
        uVar2 = exprDup(uVar3,param_5,1,0);
      }
      *(undefined8 *)(lVar1 + 0x28) = uVar2;
      uVar2 = sqlite3SrcListDup(uVar3,param_3,1);
    }
    else {
      *(long *)(lVar1 + 0x28) = param_5;
      *(long *)(lVar1 + 0x30) = param_4;
      param_5 = 0;
      param_4 = 0;
      uVar2 = param_3;
      param_3 = 0;
    }
    *(undefined8 *)(lVar1 + 0x20) = uVar2;
    *(undefined1 *)(lVar1 + 1) = param_6;
  }
  if (param_4 != 0) {
    exprListDeleteNN(uVar3,param_4);
  }
  if (param_5 != 0) {
    sqlite3ExprDeleteNN(uVar3,param_5);
  }
  sqlite3SrcListDelete(uVar3,param_3);
  return lVar1;
}

