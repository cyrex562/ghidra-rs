
undefined8 sqlite3_uri_int64(undefined8 param_1,undefined8 param_2,undefined8 param_3)

{
  int iVar1;
  long lVar2;
  undefined8 local_8;
  
  lVar2 = sqlite3_uri_parameter();
  if (lVar2 != 0) {
    iVar1 = sqlite3DecOrHexToI64(lVar2,&local_8);
    if (iVar1 != 0) {
      local_8 = param_3;
    }
    param_3 = local_8;
  }
  return param_3;
}

