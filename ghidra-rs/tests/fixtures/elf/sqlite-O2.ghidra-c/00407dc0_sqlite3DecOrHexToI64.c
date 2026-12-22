
ulong sqlite3DecOrHexToI64(char *param_1,long *param_2)

{
  byte bVar1;
  byte *pbVar2;
  char cVar3;
  size_t sVar4;
  ulong uVar5;
  long lVar6;
  byte *pbVar7;
  int iVar8;
  int iVar9;
  
  if ((*param_1 != '0') || ((param_1[1] & 0xdfU) != 0x58)) {
    sVar4 = strlen(param_1);
    uVar5 = sqlite3Atoi64(param_1,param_2,(uint)sVar4 & 0x3fffffff,1);
    return uVar5;
  }
  bVar1 = param_1[2];
  if (bVar1 == 0x30) {
    pbVar2 = (byte *)(param_1 + 3);
    do {
      pbVar7 = pbVar2;
      bVar1 = *pbVar7;
      pbVar2 = pbVar7 + 1;
    } while (bVar1 == 0x30);
    iVar8 = (int)pbVar7 - (int)param_1;
  }
  else {
    pbVar7 = (byte *)(param_1 + 2);
    iVar8 = 2;
  }
  uVar5 = (ulong)bVar1;
  iVar9 = iVar8;
  if ((sqlite3CtypeMap[uVar5] & 8) == 0) {
    lVar6 = 0;
  }
  else {
    lVar6 = 0;
    pbVar2 = (byte *)(param_1 + (long)iVar8 + 1);
    do {
      pbVar7 = pbVar2;
      cVar3 = (char)uVar5;
      uVar5 = (ulong)*pbVar7;
      iVar9 = iVar9 + 1;
      lVar6 = lVar6 * 0x10 + (ulong)((int)cVar3 + ((int)cVar3 >> 6 & 1U) * 9 & 0xf);
      pbVar2 = pbVar7 + 1;
    } while ((sqlite3CtypeMap[uVar5] & 8) != 0);
  }
  *param_2 = lVar6;
  if (*pbVar7 == 0) {
    return (ulong)((uint)(0x10 < iVar9 - iVar8) * 2);
  }
  return 2;
}

