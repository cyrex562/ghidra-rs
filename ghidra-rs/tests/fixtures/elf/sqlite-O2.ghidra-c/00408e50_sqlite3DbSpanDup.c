
void sqlite3DbSpanDup(undefined8 param_1,byte *param_2,int param_3)

{
  byte *pbVar1;
  byte bVar2;
  long lVar3;
  
  bVar2 = sqlite3CtypeMap[*param_2];
  while ((bVar2 & 1) != 0) {
    pbVar1 = param_2 + 1;
    param_2 = param_2 + 1;
    bVar2 = sqlite3CtypeMap[*pbVar1];
  }
  param_3 = param_3 - (int)param_2;
  lVar3 = (long)param_3;
  if (0 < param_3) {
    do {
      if ((sqlite3CtypeMap[param_2[lVar3 + -1]] & 1) == 0) break;
      lVar3 = lVar3 + -1;
    } while (lVar3 != 0);
  }
  sqlite3DbStrNDup();
  return;
}

