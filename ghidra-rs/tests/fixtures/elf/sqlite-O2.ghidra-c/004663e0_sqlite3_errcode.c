
uint sqlite3_errcode(long param_1)

{
  char cVar1;
  
  if (param_1 == 0) {
    return 7;
  }
  cVar1 = *(char *)(param_1 + 0x6d);
  if ((cVar1 != -0x46 && cVar1 != 'v') && (cVar1 != 'm')) {
    sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x294f3,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    return 0x15;
  }
  if (*(char *)(param_1 + 99) == '\0') {
    return *(uint *)(param_1 + 0x50) & *(uint *)(param_1 + 0x54);
  }
  return 7;
}

