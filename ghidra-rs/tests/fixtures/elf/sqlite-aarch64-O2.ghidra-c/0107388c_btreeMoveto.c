
ulong btreeMoveto(long param_1,long param_2,ulong param_3,undefined4 param_4,undefined8 param_5)

{
  short sVar1;
  int iVar2;
  long *plVar3;
  long lVar4;
  ulong uVar5;
  long lVar6;
  
  if (param_2 == 0) {
    uVar5 = sqlite3BtreeTableMoveto(param_1,param_3,param_4,param_5);
    return uVar5;
  }
  lVar6 = *(long *)(param_1 + 0x80);
  lVar4 = (ulong)*(ushort *)(lVar6 + 6) * 0x38;
  if (*(long *)(lVar6 + 0x10) == 0) {
    plVar3 = (long *)sqlite3Malloc(lVar4 + 0x50);
  }
  else {
    plVar3 = (long *)sqlite3DbMallocRawNN(*(long *)(lVar6 + 0x10),lVar4 + 0x50);
  }
  if (plVar3 == (long *)0x0) {
    return 7;
  }
  sVar1 = *(short *)(lVar6 + 6);
  *plVar3 = lVar6;
  plVar3[1] = (long)(plVar3 + 3);
  *(short *)(plVar3 + 2) = sVar1 + 1;
  sqlite3VdbeRecordUnpack(lVar6,param_3 & 0xffffffff,param_2,plVar3);
  if ((*(ushort *)(plVar3 + 2) == 0) || (*(ushort *)(lVar6 + 8) < *(ushort *)(plVar3 + 2))) {
    uVar5 = 0xb;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x10361,&DAT_01004379);
  }
  else {
    uVar5 = sqlite3BtreeIndexMoveto(param_1,plVar3,param_5);
    uVar5 = uVar5 & 0xffffffff;
  }
  lVar4 = *(long *)(*(long *)(param_1 + 0x80) + 0x10);
  if (lVar4 != 0) {
    if (*(long *)(lVar4 + 0x2f8) != 0) {
      measureAllocationSize(lVar4,plVar3);
      return uVar5;
    }
    if (plVar3 < *(long **)(lVar4 + 0x1e8)) {
      if (*(long **)(lVar4 + 0x1d8) <= plVar3) {
        lVar6 = *(long *)(lVar4 + 0x1d0);
        *(long **)(lVar4 + 0x1d0) = plVar3;
        *plVar3 = lVar6;
        return uVar5;
      }
      if (*(long **)(lVar4 + 0x1e0) <= plVar3) {
        lVar6 = *(long *)(lVar4 + 0x1c0);
        *(long **)(lVar4 + 0x1c0) = plVar3;
        *plVar3 = lVar6;
        return uVar5;
      }
    }
  }
  if (sqlite3Config != 0) {
    iVar2 = (*DAT_01118580)(plVar3);
    sqlite3Stat = sqlite3Stat - iVar2;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(plVar3);
  return uVar5;
}

