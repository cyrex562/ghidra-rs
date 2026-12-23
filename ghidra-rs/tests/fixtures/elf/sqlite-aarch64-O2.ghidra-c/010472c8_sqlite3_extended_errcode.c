
undefined4 sqlite3_extended_errcode(long param_1)

{
  char cVar1;
  
  if (param_1 != 0) {
    cVar1 = *(char *)(param_1 + 0x6d);
    if (((cVar1 != 'm') && (cVar1 != 'v')) && (cVar1 != -0x46)) {
      sqlite3_log(0x15,"API call with %s database connection pointer","invalid");
      sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x294fc,&DAT_01004379);
      return 0x15;
    }
    if (*(char *)(param_1 + 99) == '\0') {
      return *(undefined4 *)(param_1 + 0x50);
    }
  }
  return 7;
}

