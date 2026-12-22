
undefined8 sqlite3ExprIdToTrueFalse(undefined1 *param_1)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  char *pcVar4;
  byte *pbVar5;
  byte *pbVar6;
  
  if ((*(uint *)(param_1 + 4) & 0x4000400) != 0) {
    return 0;
  }
  pbVar6 = *(byte **)(param_1 + 8);
  pbVar3 = &DAT_004b70b4;
  pbVar5 = pbVar6;
  do {
    bVar1 = *pbVar5;
    if (bVar1 == *pbVar3) {
      if (bVar1 == 0) goto code_r0x0041b1df;
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar3]) {
      pcVar4 = "false";
      break;
    }
    pbVar5 = pbVar5 + 1;
    pbVar3 = pbVar3 + 1;
  } while( true );
LAB_0041b232:
  bVar1 = *pbVar6;
  if (bVar1 == *pcVar4) {
    if (bVar1 == 0) goto code_r0x0041b241;
  }
  else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[(byte)*pcVar4]) {
    return 0;
  }
  pbVar6 = pbVar6 + 1;
  pcVar4 = pcVar4 + 1;
  goto LAB_0041b232;
code_r0x0041b241:
  uVar2 = 0x20000000;
  goto LAB_0041b1e4;
code_r0x0041b1df:
  uVar2 = 0x10000000;
LAB_0041b1e4:
  *param_1 = 0xa9;
  *(uint *)(param_1 + 4) = *(uint *)(param_1 + 4) | uVar2;
  return 1;
}

