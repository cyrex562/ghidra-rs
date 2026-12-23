
undefined8 disallowAggregatesInOrderByCb(undefined8 *param_1,char *param_2)

{
  if ((*param_2 == -0x59) && (*(long *)(param_2 + 0x38) == 0)) {
    sqlite3ErrorMsg(*param_1,"misuse of aggregate: %s()",*(undefined8 *)(param_2 + 8));
    return 0;
  }
  return 0;
}

