
undefined8 sqlite3_overload_function(undefined8 param_1,undefined8 param_2,undefined4 param_3)

{
  long lVar1;
  undefined8 uVar2;
  
  lVar1 = sqlite3FindFunction();
  uVar2 = 0;
  if (lVar1 == 0) {
    lVar1 = sqlite3_mprintf(param_2);
    if (lVar1 != 0) {
      uVar2 = createFunctionApi(param_1,param_2,param_3,1,lVar1,sqlite3InvalidFunction,0,0,0,0,
                                sqlite3_free);
      return uVar2;
    }
    uVar2 = 7;
  }
  return uVar2;
}

