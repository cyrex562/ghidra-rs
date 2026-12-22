
long dbMallocRawFinish(undefined8 param_1,undefined8 param_2)

{
  long lVar1;
  
  lVar1 = sqlite3Malloc(param_2);
  if (lVar1 == 0) {
    sqlite3OomFault(param_1);
    return 0;
  }
  return lVar1;
}

