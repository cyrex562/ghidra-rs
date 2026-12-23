
void sqlite3ExprSetHeightAndFlags(long *param_1,long param_2)

{
  if ((int)param_1[6] == 0) {
    exprSetHeight(param_2);
    if (*(int *)(*param_1 + 0x94) < *(int *)(param_2 + 0x28)) {
      sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
      return;
    }
  }
  return;
}

