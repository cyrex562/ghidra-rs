
void addWhereTerm(undefined8 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                 undefined4 param_5,undefined4 param_6,byte param_7,undefined8 *param_8)

{
  undefined4 uVar1;
  undefined8 uVar2;
  long lVar3;
  long lVar4;
  undefined8 uVar5;
  
  uVar5 = *param_1;
  uVar2 = sqlite3CreateColumnExpr(uVar5);
  lVar3 = sqlite3CreateColumnExpr(uVar5,param_2,param_5,param_6);
  lVar4 = sqlite3PExpr(param_1,0x35,uVar2,lVar3);
  if ((lVar4 != 0) && ((param_7 & 1) != 0)) {
    uVar1 = *(undefined4 *)(lVar3 + 0x2c);
    *(uint *)(lVar4 + 4) = *(uint *)(lVar4 + 4) | 1;
    *(undefined4 *)(lVar4 + 0x34) = uVar1;
  }
  uVar5 = sqlite3ExprAnd(param_1,*param_8,lVar4);
  *param_8 = uVar5;
  return;
}

