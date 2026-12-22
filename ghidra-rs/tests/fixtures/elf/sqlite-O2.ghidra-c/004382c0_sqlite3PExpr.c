
undefined1 * sqlite3PExpr(long *param_1,undefined1 param_2,long param_3,long param_4)

{
  uint uVar1;
  undefined1 *puVar2;
  long lVar3;
  
  puVar2 = (undefined1 *)sqlite3DbMallocRawNN(*param_1,0x48);
  if (puVar2 == (undefined1 *)0x0) {
    lVar3 = *param_1;
    if (param_3 != 0) {
      sqlite3ExprDeleteNN(lVar3,param_3);
      lVar3 = *param_1;
    }
    if (param_4 != 0) {
      sqlite3ExprDeleteNN(lVar3,param_4);
      return (undefined1 *)0x0;
    }
  }
  else {
    *puVar2 = param_2;
    *(undefined1 (*) [16])(puVar2 + 0x31) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(puVar2 + 1) = (undefined1  [16])0x0;
    *(undefined8 *)(puVar2 + 0x40) = 0;
    *(undefined1 (*) [16])(puVar2 + 0x11) = (undefined1  [16])0x0;
    *(undefined1 (*) [16])(puVar2 + 0x21) = (undefined1  [16])0x0;
    *(undefined2 *)(puVar2 + 0x32) = 0xffff;
    if (param_4 != 0) {
      uVar1 = *(uint *)(param_4 + 4);
      *(long *)(puVar2 + 0x18) = param_4;
      *(uint *)(puVar2 + 4) = uVar1 & 0x200104;
    }
    if (param_3 != 0) {
      uVar1 = *(uint *)(param_3 + 4);
      *(long *)(puVar2 + 0x10) = param_3;
      *(uint *)(puVar2 + 4) = *(uint *)(puVar2 + 4) | uVar1 & 0x200104;
    }
    exprSetHeight(puVar2);
    if (*(int *)(*param_1 + 0x94) < *(int *)(puVar2 + 0x28)) {
      sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
      return puVar2;
    }
  }
  return puVar2;
}

