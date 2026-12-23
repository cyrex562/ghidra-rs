
void changeTempStorage(long *param_1,byte *param_2)

{
  byte bVar1;
  long lVar2;
  byte *pbVar3;
  byte *pbVar4;
  uint uVar5;
  long lVar6;
  uint uVar7;
  
  bVar1 = *param_2;
  uVar5 = (uint)bVar1;
  uVar7 = uVar5 - 0x30;
  if (2 < uVar7) {
    pbVar4 = (byte *)0x1003670;
    pbVar3 = param_2;
    do {
      pbVar3 = pbVar3 + 1;
      if (uVar5 == *pbVar4) {
        if (uVar5 == 0) goto code_r0x010e3d6c;
      }
      else if (sqlite3UpperToLower[uVar5] != sqlite3UpperToLower[*pbVar4]) {
        pbVar4 = (byte *)0x1000feb;
        goto LAB_010e3d9c;
      }
      uVar5 = (uint)*pbVar3;
      pbVar4 = pbVar4 + 1;
    } while( true );
  }
LAB_010e3db8:
  lVar6 = *param_1;
  if (uVar7 != *(byte *)(lVar6 + 0x62)) {
    lVar2 = *(long *)(*(long *)(lVar6 + 0x20) + 0x28);
    if (lVar2 != 0) {
      if ((*(char *)(lVar6 + 0x61) == '\0') || (*(char *)(lVar2 + 0x10) != '\0')) {
        sqlite3ErrorMsg(param_1,"temporary storage cannot be changed from within a transaction");
        return;
      }
      sqlite3BtreeClose(lVar2);
      *(undefined8 *)(*(long *)(lVar6 + 0x20) + 0x28) = 0;
      sqlite3ResetAllSchemasOfConnection(lVar6);
    }
    *(char *)(lVar6 + 0x62) = (char)uVar7;
  }
  return;
LAB_010e3d9c:
  param_2 = param_2 + 1;
  if (bVar1 == *pbVar4) {
    if (bVar1 == 0) goto code_r0x010e3dac;
  }
  else if (sqlite3UpperToLower[bVar1] != sqlite3UpperToLower[*pbVar4]) {
    uVar7 = 0;
    goto LAB_010e3db8;
  }
  bVar1 = *param_2;
  pbVar4 = pbVar4 + 1;
  goto LAB_010e3d9c;
code_r0x010e3dac:
  uVar7 = 2;
  goto LAB_010e3db8;
code_r0x010e3d6c:
  uVar7 = 1;
  goto LAB_010e3db8;
}

