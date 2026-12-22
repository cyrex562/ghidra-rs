
uint sqlite3_db_readonly(long param_1,long param_2)

{
  int iVar1;
  long lVar2;
  
  if (param_2 == 0) {
    lVar2 = 0;
  }
  else {
    iVar1 = sqlite3FindDbName();
    if (iVar1 < 0) {
      return 0xffffffff;
    }
    lVar2 = (long)iVar1 << 5;
  }
  lVar2 = *(long *)(*(long *)(param_1 + 0x20) + 8 + lVar2);
  if (lVar2 == 0) {
    return 0xffffffff;
  }
  return *(ushort *)(*(long *)(lVar2 + 8) + 0x28) & 1;
}

