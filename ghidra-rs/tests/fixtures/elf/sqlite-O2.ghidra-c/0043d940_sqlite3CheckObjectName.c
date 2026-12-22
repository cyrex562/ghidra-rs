
undefined8 sqlite3CheckObjectName(long *param_1,byte *param_2,undefined8 param_3,undefined8 param_4)

{
  long lVar1;
  int iVar2;
  char *pcVar3;
  byte *pbVar4;
  undefined8 *puVar5;
  
  lVar1 = *param_1;
  if (((((uint)*(ulong *)(lVar1 + 0x30) & 0x10000001) == 1) || ((*(byte *)(lVar1 + 0xc6) & 2) != 0))
     || (DAT_004d9169 == '\0')) {
    return 0;
  }
  if (*(char *)(lVar1 + 0xc5) == '\0') {
    if (*(char *)((long)param_1 + 0x1e) == '\0') {
      pcVar3 = "sqlite_";
      pbVar4 = param_2;
      do {
        if ((*pbVar4 == 0) || (sqlite3UpperToLower[*pbVar4] != sqlite3UpperToLower[(byte)*pcVar3]))
        {
          if (sqlite3UpperToLower[*pbVar4] != sqlite3UpperToLower[(byte)*pcVar3]) goto LAB_0043da07;
          break;
        }
        pbVar4 = pbVar4 + 1;
        pcVar3 = pcVar3 + 1;
      } while (param_2 + 7 != pbVar4);
    }
    else {
LAB_0043da07:
      if ((*(ulong *)(lVar1 + 0x30) & 0x10000000) == 0) {
        return 0;
      }
      if (*(long *)(lVar1 + 0x230) != 0) {
        return 0;
      }
      if (*(int *)(lVar1 + 0xdc) != 0) {
        return 0;
      }
      if ((0 < *(int *)(lVar1 + 0x214)) && (*(long *)(lVar1 + 0x238) == 0)) {
        return 0;
      }
      iVar2 = sqlite3ShadowTableName(lVar1,param_2);
      if (iVar2 == 0) {
        return 0;
      }
    }
    sqlite3ErrorMsg(param_1,"object name reserved for internal use: %s",param_2);
  }
  else {
    puVar5 = *(undefined8 **)(lVar1 + 200);
    iVar2 = sqlite3_stricmp(param_3,*puVar5);
    if (((iVar2 == 0) && (iVar2 = sqlite3_stricmp(param_2,puVar5[1]), iVar2 == 0)) &&
       (iVar2 = sqlite3_stricmp(param_4,puVar5[2]), iVar2 == 0)) {
      return 0;
    }
    sqlite3ErrorMsg(param_1,"");
  }
  return 1;
}

