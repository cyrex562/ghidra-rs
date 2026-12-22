
void sqlite3DeleteTrigger_part_0(undefined8 param_1,long *param_2)

{
  sqlite3DeleteTriggerStep(param_1,param_2[7]);
  if (*param_2 != 0) {
    sqlite3DbFreeNN(param_1);
  }
  if (param_2[1] != 0) {
    sqlite3DbFreeNN(param_1);
  }
  if (param_2[3] != 0) {
    sqlite3ExprDeleteNN(param_1);
  }
  if (param_2[4] != 0) {
    sqlite3IdListDelete_part_0(param_1);
  }
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

