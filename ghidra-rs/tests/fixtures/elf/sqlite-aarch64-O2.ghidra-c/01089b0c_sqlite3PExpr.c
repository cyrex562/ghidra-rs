
undefined8 * sqlite3PExpr(long *param_1,undefined1 param_2,long param_3,long param_4)

{
  uint uVar1;
  undefined8 *puVar2;
  uint uVar3;
  
  puVar2 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
  if (puVar2 == (undefined8 *)0x0) {
    if (param_3 != 0) {
      sqlite3ExprDeleteNN(*param_1,param_3);
    }
    if (param_4 != 0) {
      sqlite3ExprDeleteNN(*param_1,param_4);
    }
  }
  else {
    puVar2[8] = 0;
    puVar2[1] = 0;
    *puVar2 = 0;
    puVar2[3] = 0;
    puVar2[2] = 0;
    puVar2[5] = 0;
    puVar2[4] = 0;
    puVar2[7] = 0;
    puVar2[6] = 0;
    *(undefined1 *)puVar2 = param_2;
    *(undefined2 *)((long)puVar2 + 0x32) = 0xffff;
    if (param_4 == 0) {
      uVar3 = 0;
    }
    else {
      uVar3 = *(uint *)(param_4 + 4);
      puVar2[3] = param_4;
      uVar3 = uVar3 & 0x200104;
      *(uint *)((long)puVar2 + 4) = uVar3;
    }
    if (param_3 != 0) {
      uVar1 = *(uint *)(param_3 + 4);
      puVar2[2] = param_3;
      *(uint *)((long)puVar2 + 4) = uVar3 | uVar1 & 0x200104;
    }
    exprSetHeight(puVar2);
    if (*(int *)(*param_1 + 0x94) < *(int *)(puVar2 + 5)) {
      sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
    }
  }
  return puVar2;
}

