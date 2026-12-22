
void sqlite3Dequote(byte *param_1)

{
  int iVar1;
  byte *pbVar2;
  long lVar3;
  byte bVar4;
  
  if ((param_1 == (byte *)0x0) || (bVar4 = *param_1, -1 < (char)sqlite3CtypeMap[bVar4])) {
    return;
  }
  if (bVar4 == 0x5b) {
    bVar4 = 0x5d;
  }
  iVar1 = 1;
  pbVar2 = param_1;
  do {
    lVar3 = (long)iVar1;
    if (param_1[lVar3] == bVar4) {
      if (param_1[(long)iVar1 + 1] != bVar4) {
        *pbVar2 = 0;
        return;
      }
      iVar1 = iVar1 + 1;
    }
    *pbVar2 = param_1[lVar3];
    iVar1 = iVar1 + 1;
    pbVar2 = pbVar2 + 1;
  } while( true );
}

