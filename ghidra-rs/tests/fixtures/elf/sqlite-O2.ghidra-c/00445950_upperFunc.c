
void upperFunc(undefined8 param_1,undefined8 param_2,long *param_3)

{
  int iVar1;
  long lVar2;
  long lVar3;
  long lVar4;
  
  lVar3 = *param_3;
  if (lVar3 == 0) {
LAB_00445a50:
    sqlite3ValueBytes(lVar3,1);
    return;
  }
  if (((~*(ushort *)(lVar3 + 8) & 0x202) == 0) && (*(char *)(lVar3 + 10) == '\x01')) {
    lVar2 = *(long *)(lVar3 + 0x10);
  }
  else {
    if ((*(ushort *)(lVar3 + 8) & 1) != 0) goto LAB_00445a50;
    lVar2 = valueToText(lVar3,1);
    lVar3 = *param_3;
  }
  iVar1 = sqlite3ValueBytes(lVar3,1);
  if (lVar2 != 0) {
    lVar3 = contextMalloc(param_1,(long)iVar1 + 1);
    if (lVar3 != 0) {
      lVar4 = 0;
      if (0 < iVar1) {
        do {
          *(byte *)(lVar3 + lVar4) =
               ~(sqlite3CtypeMap[*(byte *)(lVar2 + lVar4)] & 0x20) & *(byte *)(lVar2 + lVar4);
          lVar4 = lVar4 + 1;
        } while (iVar1 != lVar4);
      }
      setResultStrOrError(param_1,lVar3,iVar1,1,sqlite3_free);
      return;
    }
  }
  return;
}

