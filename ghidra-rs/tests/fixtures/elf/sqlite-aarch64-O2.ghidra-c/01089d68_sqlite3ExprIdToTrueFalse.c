
void sqlite3ExprIdToTrueFalse(undefined1 *param_1)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  byte *pbVar4;
  char *pcVar5;
  byte *pbVar6;
  
  if ((*(uint *)(param_1 + 4) & 0x4000400) != 0) {
    return;
  }
  pbVar3 = *(byte **)(param_1 + 8);
  pbVar4 = &DAT_010032e0;
  pbVar6 = pbVar3;
  do {
    bVar1 = *pbVar6;
    if (bVar1 == *pbVar4) {
      if (bVar1 == 0) goto code_r0x01089dc0;
    }
    else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar4]) {
      pcVar5 = "false";
      break;
    }
    pbVar6 = pbVar6 + 1;
    pbVar4 = pbVar4 + 1;
  } while( true );
LAB_01089dec:
  bVar1 = *pbVar3;
  if (bVar1 == *pcVar5) {
    if (bVar1 == 0) goto code_r0x01089e00;
  }
  else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[(byte)*pcVar5]) {
    return;
  }
  pbVar3 = pbVar3 + 1;
  pcVar5 = pcVar5 + 1;
  goto LAB_01089dec;
code_r0x01089e00:
  uVar2 = 0x20000000;
  goto LAB_01089e04;
code_r0x01089dc0:
  uVar2 = 0x10000000;
LAB_01089e04:
  *param_1 = 0xa9;
  *(uint *)(param_1 + 4) = uVar2 | *(uint *)(param_1 + 4);
  return;
}

