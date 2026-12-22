
undefined8 sqlite3SafetyCheckOk(long param_1)

{
  char cVar1;
  
  if (param_1 == 0) {
    sqlite3_log(0x15,"API call with %s database connection pointer","NULL");
  }
  else {
    cVar1 = *(char *)(param_1 + 0x6d);
    if (cVar1 == 'v') {
      return 1;
    }
    if ((cVar1 == 'm') || (cVar1 == -0x46)) {
      sqlite3_log(0x15,"API call with %s database connection pointer","unopened");
    }
    else {
      sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
    }
  }
  return 0;
}

