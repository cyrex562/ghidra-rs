
void vdbeClrCopy(undefined8 param_1,undefined8 param_2,undefined4 param_3)

{
  vdbeMemClearExternAndSetNull();
  sqlite3VdbeMemShallowCopy(param_1,param_2,param_3);
  return;
}

