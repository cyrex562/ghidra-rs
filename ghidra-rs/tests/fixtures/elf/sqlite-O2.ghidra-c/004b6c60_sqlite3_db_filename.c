
undefined8 sqlite3_db_filename(long param_1,long param_2)

{
  int iVar1;
  long lVar2;
  undefined8 uVar3;
  
  if (param_2 == 0) {
    lVar2 = 0;
  }
  else {
    iVar1 = sqlite3FindDbName();
    if (iVar1 < 0) {
      return 0;
    }
    lVar2 = (long)iVar1 << 5;
  }
  lVar2 = *(long *)(*(long *)(param_1 + 0x20) + 8 + lVar2);
  uVar3 = 0;
  if (lVar2 != 0) {
    lVar2 = **(long **)(lVar2 + 8);
    uVar3 = 0x4bbb14;
    if (*(char *)(lVar2 + 0x13) == '\0') {
      uVar3 = *(undefined8 *)(lVar2 + 0xd0);
    }
  }
  return uVar3;
}

