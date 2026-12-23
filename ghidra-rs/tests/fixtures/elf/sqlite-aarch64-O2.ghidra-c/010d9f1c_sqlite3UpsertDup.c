
undefined8 sqlite3UpsertDup(undefined8 param_1,undefined8 *param_2)

{
  undefined8 uVar1;
  undefined8 uVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  
  if (param_2 == (undefined8 *)0x0) {
    return 0;
  }
  uVar1 = sqlite3ExprListDup(param_1,*param_2,0);
  if (param_2[1] == 0) {
    uVar2 = 0;
  }
  else {
    uVar2 = exprDup(param_1,param_2[1],0,0);
  }
  uVar3 = sqlite3ExprListDup(param_1,param_2[2],0);
  if (param_2[3] == 0) {
    uVar4 = 0;
  }
  else {
    uVar4 = exprDup(param_1,param_2[3],0,0);
  }
  uVar5 = sqlite3UpsertDup(param_1,param_2[4]);
  uVar1 = sqlite3UpsertNew(param_1,uVar1,uVar2,uVar3,uVar4,uVar5);
  return uVar1;
}

