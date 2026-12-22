
undefined8 sqlite3_compileoption_used(byte *param_1)

{
  byte bVar1;
  int iVar2;
  size_t sVar3;
  char *pcVar4;
  byte *pbVar5;
  byte *__s;
  undefined **ppuVar6;
  undefined **ppuVar7;
  undefined *puVar8;
  uint uVar9;
  
  if (param_1 == (byte *)0x0) {
    __s = (byte *)0x0;
    uVar9 = 0;
  }
  else {
    __s = param_1 + 7;
    pcVar4 = "SQLITE_";
    pbVar5 = param_1;
    do {
      if ((*pbVar5 == 0) || (sqlite3UpperToLower[*pbVar5] != sqlite3UpperToLower[(byte)*pcVar4])) {
        if (sqlite3UpperToLower[*pbVar5] != sqlite3UpperToLower[(byte)*pcVar4]) {
          __s = param_1;
        }
        break;
      }
      pbVar5 = pbVar5 + 1;
      pcVar4 = pcVar4 + 1;
    } while (pbVar5 != __s);
    sVar3 = strlen((char *)__s);
    uVar9 = (uint)sVar3 & 0x3fffffff;
  }
  ppuVar6 = &sqlite3azCompileOpt;
  while( true ) {
    puVar8 = *ppuVar6;
    ppuVar7 = ppuVar6;
    if (__s != (byte *)0x0) break;
    if (puVar8 == (undefined *)0x0) {
LAB_004b6d98:
      bVar1 = sqlite3CtypeMap[((byte *)(long)(int)uVar9)[(long)puVar8]];
    }
    else {
      do {
        ppuVar6 = ppuVar7 + 1;
        if (ppuVar6 == &PTR_analyzeAggregate_004d8d28) {
          return 0;
        }
        if (ppuVar7[1] == (undefined *)0x0) {
          puVar8 = (undefined *)0x0;
          goto LAB_004b6d98;
        }
        ppuVar7 = ppuVar7 + 2;
        if (ppuVar7 == &PTR_analyzeAggregate_004d8d28) {
          return 0;
        }
      } while (*ppuVar7 != (undefined *)0x0);
      bVar1 = sqlite3CtypeMap[*(byte *)(long)(int)uVar9];
      ppuVar6 = ppuVar7;
    }
    if ((bVar1 & 0x46) == 0) {
      return 1;
    }
    ppuVar6 = ppuVar6 + 1;
    if (ppuVar6 == &PTR_analyzeAggregate_004d8d28) {
      return 0;
    }
  }
  do {
    ppuVar6 = ppuVar7;
    if (puVar8 == (undefined *)0x0) {
      ppuVar6 = ppuVar7 + 1;
      if (ppuVar6 == &PTR_analyzeAggregate_004d8d28) {
        return 0;
      }
      puVar8 = ppuVar7[1];
      if (puVar8 != (undefined *)0x0) goto LAB_004b6dc2;
      ppuVar7 = ppuVar7 + 2;
    }
    else {
LAB_004b6dc2:
      iVar2 = sqlite3_strnicmp_part_0(__s,puVar8,uVar9);
      if (iVar2 == 0) goto LAB_004b6d98;
      ppuVar7 = ppuVar6 + 1;
    }
    if (ppuVar7 == &PTR_analyzeAggregate_004d8d28) {
      return 0;
    }
    puVar8 = *ppuVar7;
  } while( true );
}

