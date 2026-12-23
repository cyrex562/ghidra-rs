
void sqlite3ExprFunctionUsable(long *param_1,long param_2,long param_3)

{
  if (((*(byte *)(param_2 + 7) >> 6 & 1) == 0) ||
     (((*(byte *)(param_3 + 6) >> 3 & 1) == 0 && (*(char *)(*param_1 + 0x30) < '\0')))) {
    return;
  }
  sqlite3ErrorMsg(param_1,"unsafe use of %s()",*(undefined8 *)(param_3 + 0x38));
  return;
}

