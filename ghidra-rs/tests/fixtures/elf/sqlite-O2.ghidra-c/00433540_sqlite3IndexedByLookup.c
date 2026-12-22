
undefined8 sqlite3IndexedByLookup(long param_1,long param_2)

{
  byte bVar1;
  byte bVar2;
  long *plVar3;
  long lVar4;
  
  plVar3 = *(long **)(*(long *)(param_2 + 0x20) + 0x10);
joined_r0x0043355c:
  if (plVar3 == (long *)0x0) {
    sqlite3ErrorMsg(param_1,"no such index: %s",*(long *)(param_2 + 0x60),0);
    *(undefined1 *)(param_1 + 0x1d) = 1;
    return 1;
  }
  lVar4 = 0;
  do {
    bVar1 = *(byte *)(*plVar3 + lVar4);
    bVar2 = *(byte *)(*(long *)(param_2 + 0x60) + lVar4);
    if (bVar1 == bVar2) {
      if (bVar1 == 0) {
        *(long **)(param_2 + 0x68) = plVar3;
        return 0;
      }
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[bVar2]) break;
    lVar4 = lVar4 + 1;
  } while( true );
  plVar3 = (long *)plVar3[5];
  goto joined_r0x0043355c;
}

