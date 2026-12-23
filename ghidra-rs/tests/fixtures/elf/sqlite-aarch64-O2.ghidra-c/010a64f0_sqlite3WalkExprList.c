
void sqlite3WalkExprList(undefined8 param_1,int *param_2)

{
  int iVar1;
  int iVar2;
  long *plVar3;
  
  if ((param_2 != (int *)0x0) && (iVar2 = *param_2, 0 < iVar2)) {
    plVar3 = (long *)(param_2 + 2);
    for (; ((*plVar3 == 0 || (iVar1 = walkExpr(param_1), iVar1 == 0)) && (1 < iVar2));
        iVar2 = iVar2 + -1) {
      plVar3 = plVar3 + 3;
    }
  }
  return;
}

