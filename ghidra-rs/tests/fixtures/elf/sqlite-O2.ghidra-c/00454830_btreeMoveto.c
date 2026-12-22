
ulong btreeMoveto(long param_1,long param_2,ulong param_3,undefined4 param_4,undefined8 param_5)

{
  long lVar1;
  uint uVar2;
  long lVar3;
  ulong uVar4;
  
  if (param_2 == 0) {
    uVar4 = sqlite3BtreeTableMoveto(param_1,param_3,param_4,param_5);
    return uVar4;
  }
  lVar1 = *(long *)(param_1 + 0x80);
  lVar3 = sqlite3VdbeAllocUnpackedRecord(lVar1);
  if (lVar3 == 0) {
    uVar4 = 7;
  }
  else {
    sqlite3VdbeRecordUnpack(lVar1,param_3 & 0xffffffff,param_2,lVar3);
    if ((*(ushort *)(lVar3 + 0x10) == 0) || (*(ushort *)(lVar1 + 8) < *(ushort *)(lVar3 + 0x10))) {
      uVar4 = 0xb;
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10361,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    }
    else {
      uVar2 = sqlite3BtreeIndexMoveto(param_1,lVar3,param_5);
      uVar4 = (ulong)uVar2;
    }
    sqlite3DbFreeNN(*(undefined8 *)(*(long *)(param_1 + 0x80) + 0x10),lVar3);
  }
  return uVar4;
}

