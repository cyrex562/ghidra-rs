
undefined8 decodeFlags(long param_1,uint param_2)

{
  undefined2 uVar1;
  long lVar2;
  int iVar3;
  code *pcVar4;
  
  iVar3 = (int)param_2 >> 3;
  *(char *)(param_1 + 8) = (char)iVar3;
  *(char *)(param_1 + 10) = ('\x01' - (char)iVar3) * '\x04';
  *(code **)(param_1 + 0x78) = cellSizePtr;
  lVar2 = *(long *)(param_1 + 0x48);
  if ((param_2 & 0xfffffff7) == 5) {
    *(undefined1 *)(param_1 + 1) = 1;
    if (iVar3 != 0) {
      pcVar4 = btreeParseCellPtr;
    }
    else {
      pcVar4 = btreeParseCellPtrNoPayload;
      *(code **)(param_1 + 0x78) = cellSizePtrNoPayload;
    }
    *(bool *)(param_1 + 2) = iVar3 != 0;
    *(code **)(param_1 + 0x80) = pcVar4;
    *(undefined2 *)(param_1 + 0xe) = *(undefined2 *)(lVar2 + 0x2e);
    *(undefined2 *)(param_1 + 0x10) = *(undefined2 *)(lVar2 + 0x30);
    *(undefined1 *)(param_1 + 0xb) = *(undefined1 *)(lVar2 + 0x25);
    return 0;
  }
  if ((param_2 & 0xfffffff7) == 2) {
    *(undefined2 *)(param_1 + 1) = 0;
    uVar1 = *(undefined2 *)(lVar2 + 0x2a);
    *(code **)(param_1 + 0x80) = btreeParseCellPtrIndex;
    *(undefined2 *)(param_1 + 0xe) = uVar1;
    *(undefined2 *)(param_1 + 0x10) = *(undefined2 *)(lVar2 + 0x2c);
    *(undefined1 *)(param_1 + 0xb) = *(undefined1 *)(lVar2 + 0x25);
    return 0;
  }
  sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10781,
              "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
  return 0xb;
}

