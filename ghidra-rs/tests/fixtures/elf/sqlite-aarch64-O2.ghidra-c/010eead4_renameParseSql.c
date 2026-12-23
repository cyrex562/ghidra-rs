
int renameParseSql(long *param_1,byte *param_2,long param_3,long param_4,int param_5)

{
  byte bVar1;
  char cVar2;
  int iVar3;
  uint uVar4;
  ulong uVar5;
  undefined8 *puVar6;
  undefined1 uVar7;
  byte *pbVar8;
  byte *pbVar9;
  long local_18;
  
  uVar7 = 1;
  local_18 = 0;
  if (param_5 == 0) {
    if (param_2 == (byte *)0x0) {
      uVar7 = 0xff;
    }
    else {
      uVar4 = *(int *)(param_3 + 0x28) - 1;
      uVar5 = (ulong)uVar4;
      if (*(int *)(param_3 + 0x28) < 1) {
LAB_010eebc0:
        uVar7 = (undefined1)uVar4;
      }
      else {
        puVar6 = (undefined8 *)(*(long *)(param_3 + 0x20) + uVar5 * 0x20);
        do {
          uVar4 = (uint)uVar5;
          pbVar8 = (byte *)*puVar6;
          if (pbVar8 != (byte *)0x0) {
            pbVar9 = param_2;
            do {
              bVar1 = *pbVar8;
              if (bVar1 == *pbVar9) {
                if (bVar1 == 0) goto LAB_010eebc0;
              }
              else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar9]) break;
              pbVar8 = pbVar8 + 1;
              pbVar9 = pbVar9 + 1;
            } while( true );
          }
          if (uVar4 == 0) {
            pbVar8 = &DAT_01002ed9;
            pbVar9 = param_2;
            do {
              bVar1 = *pbVar8;
              if (bVar1 == *pbVar9) {
                if (bVar1 == 0) {
                  uVar7 = 0;
                  goto LAB_010eebcc;
                }
              }
              else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar9]) break;
              pbVar8 = pbVar8 + 1;
              pbVar9 = pbVar9 + 1;
            } while( true );
          }
          uVar5 = (ulong)(uVar4 - 1);
          puVar6 = puVar6 + -4;
          uVar7 = 0xff;
        } while (0 < (int)uVar4);
      }
    }
  }
LAB_010eebcc:
  *(undefined1 *)(param_3 + 0xc4) = uVar7;
  param_1[0x31] = 0;
  *param_1 = param_3;
  param_1[2] = 0;
  param_1[1] = 0;
  param_1[0x22] = 0;
  param_1[0x21] = 0;
  param_1[0x24] = 0;
  param_1[0x23] = 0;
  param_1[0x26] = 0;
  param_1[0x25] = 0;
  param_1[0x28] = 0;
  param_1[0x27] = 0;
  param_1[0x2a] = 0;
  param_1[0x29] = 0;
  param_1[0x2c] = 0;
  param_1[0x2b] = 0;
  param_1[0x2e] = 0;
  param_1[0x2d] = 0;
  param_1[0x30] = 0;
  param_1[0x2f] = 0;
  param_1[0x20] = 0;
  param_1[0x1f] = 0;
  param_1[0x1e] = 0;
  param_1[0x1d] = 0;
  param_1[0x1c] = 0;
  param_1[0x1b] = 0;
  param_1[0x1a] = 0;
  param_1[0x19] = 0;
  param_1[0x18] = 0;
  param_1[0x17] = 0;
  param_1[0x16] = 0;
  param_1[0x15] = 0;
  param_1[0x14] = 0;
  param_1[0x13] = 0;
  param_1[0x12] = 0;
  param_1[0x11] = 0;
  param_1[0x10] = 0;
  param_1[0xf] = 0;
  param_1[0xe] = 0;
  param_1[0xd] = 0;
  param_1[0xc] = 0;
  param_1[0xb] = 0;
  param_1[10] = 0;
  param_1[9] = 0;
  param_1[8] = 0;
  param_1[7] = 0;
  param_1[6] = 0;
  param_1[5] = 0;
  param_1[4] = 0;
  param_1[3] = 0;
  *(undefined1 *)((long)param_1 + 0x10c) = 2;
  *(undefined4 *)(param_1 + 0x17) = 1;
  if (param_4 == 0) {
    iVar3 = 7;
  }
  else {
    iVar3 = sqlite3RunParser(param_1,param_4,&local_18);
  }
  cVar2 = *(char *)(param_3 + 99);
  param_1[1] = local_18;
  if (cVar2 != '\0') {
    iVar3 = 7;
  }
  if (iVar3 == 0) {
    if (((param_1[0x27] == 0) && (param_1[0x28] == 0)) && (param_1[0x29] == 0)) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1aa4a,&DAT_01004379);
      iVar3 = 0xb;
    }
    else {
      iVar3 = 0;
    }
  }
  *(undefined1 *)(param_3 + 0xc4) = 0;
  return iVar3;
}

