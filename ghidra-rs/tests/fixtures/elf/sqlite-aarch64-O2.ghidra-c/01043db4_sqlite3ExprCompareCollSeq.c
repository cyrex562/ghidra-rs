
long sqlite3ExprCompareCollSeq(undefined8 param_1,long param_2)

{
  long lVar1;
  long lVar2;
  
  if ((*(byte *)(param_2 + 5) >> 1 & 1) == 0) {
    lVar2 = *(long *)(param_2 + 0x10);
    if ((*(byte *)(lVar2 + 5) & 1) != 0) goto LAB_01043e28;
    lVar1 = lVar2;
    lVar2 = *(long *)(param_2 + 0x18);
  }
  else {
    lVar2 = *(long *)(param_2 + 0x18);
    if ((*(byte *)(lVar2 + 5) & 1) != 0) goto LAB_01043e28;
    lVar1 = lVar2;
    lVar2 = *(long *)(param_2 + 0x10);
  }
  if (((lVar2 == 0) || ((*(byte *)(lVar2 + 5) & 1) == 0)) &&
     (lVar1 = sqlite3ExprCollSeq(param_1,lVar1), lVar1 != 0)) {
    return lVar1;
  }
LAB_01043e28:
  lVar2 = sqlite3ExprCollSeq(param_1,lVar2);
  return lVar2;
}

