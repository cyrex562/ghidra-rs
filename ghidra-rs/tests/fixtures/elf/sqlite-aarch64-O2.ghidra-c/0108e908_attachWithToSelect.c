
long attachWithToSelect(undefined8 *param_1,long param_2,undefined8 param_3)

{
  if (param_2 == 0) {
    sqlite3WithDelete(*param_1,param_3);
  }
  else {
    *(undefined8 *)(param_2 + 0x68) = param_3;
    parserDoubleLinkSelect(param_1,param_2);
  }
  return param_2;
}

