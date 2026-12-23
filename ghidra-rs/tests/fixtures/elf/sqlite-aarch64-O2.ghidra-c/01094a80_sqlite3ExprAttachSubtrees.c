
void sqlite3ExprAttachSubtrees(undefined8 param_1,long param_2,long param_3,long param_4)

{
  uint uVar1;
  
  if (param_2 != 0) {
    if (param_4 != 0) {
      uVar1 = *(uint *)(param_4 + 4);
      *(long *)(param_2 + 0x18) = param_4;
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | uVar1 & 0x200104;
    }
    if (param_3 != 0) {
      uVar1 = *(uint *)(param_3 + 4);
      *(long *)(param_2 + 0x10) = param_3;
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | uVar1 & 0x200104;
    }
    exprSetHeight(param_2);
    return;
  }
  if (param_3 != 0) {
    sqlite3ExprDeleteNN(param_1,param_3);
  }
  if (param_4 == 0) {
    return;
  }
  sqlite3ExprDeleteNN(param_1,param_4);
  return;
}

