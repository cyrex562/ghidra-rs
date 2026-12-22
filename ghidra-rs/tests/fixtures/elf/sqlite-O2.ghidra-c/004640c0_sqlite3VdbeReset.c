
uint sqlite3VdbeReset(long *param_1)

{
  byte bVar1;
  uint uVar2;
  long lVar3;
  long lVar4;
  uint uVar5;
  undefined *puVar6;
  
  lVar3 = *param_1;
  sqlite3VdbeHalt();
  if (*(int *)((long)param_1 + 0x34) < 0) {
    lVar4 = param_1[0x16];
    if (((int)param_1[7] != 0) && ((*(byte *)((long)param_1 + 0xce) & 3) != 0)) {
      puVar6 = &DAT_004b7643;
      if (lVar4 == 0) {
        puVar6 = (undefined *)0x0;
      }
      sqlite3ErrorWithMsg(lVar3,(int)param_1[7],puVar6,lVar4);
      lVar4 = param_1[0x16];
    }
  }
  else {
    if ((*(long *)(lVar3 + 0x188) == 0) && (param_1[0x16] == 0)) {
      uVar5 = *(uint *)(param_1 + 7);
      bVar1 = *(byte *)((long)param_1 + 0xce);
      *(uint *)(lVar3 + 0x50) = uVar5;
      if ((bVar1 & 0x20) != 0) {
        *(byte *)((long)param_1 + 0xce) = bVar1 & 0xfc | 1;
      }
      goto LAB_0046411b;
    }
    sqlite3VdbeTransferError(param_1);
    lVar4 = param_1[0x16];
    if ((*(byte *)((long)param_1 + 0xce) & 0x20) != 0) {
      *(byte *)((long)param_1 + 0xce) = *(byte *)((long)param_1 + 0xce) & 0xfc | 1;
    }
  }
  if (lVar4 == 0) {
    uVar5 = *(uint *)(param_1 + 7);
  }
  else {
    sqlite3DbFreeNN(lVar3);
    uVar5 = *(uint *)(param_1 + 7);
    param_1[0x16] = 0;
  }
LAB_0046411b:
  param_1[0x15] = 0;
  uVar2 = *(uint *)(lVar3 + 0x54);
  *(undefined4 *)((long)param_1 + 0x24) = 0x48fa9f76;
  return uVar5 & uVar2;
}

