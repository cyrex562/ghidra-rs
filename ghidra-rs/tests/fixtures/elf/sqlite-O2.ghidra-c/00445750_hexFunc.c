
void hexFunc(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  byte *pbVar1;
  byte bVar2;
  char cVar3;
  int iVar4;
  byte *pbVar5;
  char *pcVar6;
  char *pcVar7;
  
  pbVar5 = (byte *)sqlite3_value_blob(*param_3);
  iVar4 = sqlite3ValueBytes(*param_3,1);
  pcVar6 = (char *)contextMalloc(param_1,(long)iVar4 * 2 + 1);
  if (pcVar6 == (char *)0x0) {
    return;
  }
  pcVar7 = pcVar6;
  if (0 < iVar4) {
    pbVar1 = pbVar5 + iVar4;
    do {
      bVar2 = *pbVar5;
      pbVar5 = pbVar5 + 1;
      cVar3 = "0123456789ABCDEF%_"[bVar2 & 0xf];
      *pcVar7 = "0123456789ABCDEF%_"[bVar2 >> 4];
      pcVar7[1] = cVar3;
      pcVar7 = pcVar7 + 2;
    } while (pbVar5 != pbVar1);
    pcVar7 = pcVar6 + (ulong)(iVar4 - 1) * 2 + 2;
  }
  *pcVar7 = '\0';
  setResultStrOrError(param_1,pcVar6,iVar4 * 2,1,sqlite3_free);
  return;
}

