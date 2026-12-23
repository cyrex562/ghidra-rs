
long sqlite3ExprAddCollateToken(undefined8 *param_1,long param_2,long param_3)

{
  long lVar1;
  
  if ((*(int *)(param_3 + 8) != 0) && (lVar1 = sqlite3ExprAlloc(*param_1,0x70), lVar1 != 0)) {
    *(long *)(lVar1 + 0x10) = param_2;
    *(uint *)(lVar1 + 4) = *(uint *)(lVar1 + 4) | 0x1100;
    param_2 = lVar1;
  }
  return param_2;
}

