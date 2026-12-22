
void sqlite3SelectDelete(undefined8 param_1,long param_2)

{
  if (param_2 == 0) {
    return;
  }
  clearSelect(param_1,param_2,1);
  return;
}

