
void sqlite3ResultStrAccum(long *param_1,long param_2)

{
  byte bVar1;
  char *pcVar2;
  
  bVar1 = *(byte *)(param_2 + 0x1c);
  if (bVar1 == 0) {
    if ((*(byte *)(param_2 + 0x1d) >> 2 & 1) != 0) {
      setResultStrOrError(param_1,*(undefined8 *)(param_2 + 8),*(undefined4 *)(param_2 + 0x18),1,
                          sqlite3OomFault);
      return;
    }
    setResultStrOrError(param_1,"",0,1,0);
  }
  else {
    *(uint *)((long)param_1 + 0x24) = (uint)bVar1;
    if ((*(ushort *)(*param_1 + 8) & 1) != 0) {
      if (bVar1 == 100) {
        pcVar2 = "another row available";
      }
      else if (bVar1 == 0x65) {
        pcVar2 = "no more rows available";
      }
      else if ((bVar1 < 0x1d) && ((1L << ((ulong)bVar1 & 0x3f) & 0x1410004U) == 0)) {
        pcVar2 = (&sqlite3ErrStr_aMsg)[bVar1];
      }
      else {
        pcVar2 = "unknown error";
      }
      sqlite3VdbeMemSetStr(*param_1,pcVar2,0xffffffffffffffff,1,0);
    }
  }
  sqlite3_str_reset(param_2);
  return;
}

