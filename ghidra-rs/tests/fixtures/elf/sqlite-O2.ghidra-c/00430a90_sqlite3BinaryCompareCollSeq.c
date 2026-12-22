
void sqlite3BinaryCompareCollSeq(undefined8 param_1,long param_2,long param_3)

{
  long lVar1;
  
  if ((*(byte *)(param_2 + 5) & 1) == 0) {
    if ((param_3 != 0) && ((*(byte *)(param_3 + 5) & 1) != 0)) {
      sqlite3ExprCollSeq(param_1,param_3);
      return;
    }
    lVar1 = sqlite3ExprCollSeq();
    if (lVar1 != 0) {
      return;
    }
    param_2 = param_3;
  }
  sqlite3ExprCollSeq(param_1,param_2);
  return;
}

