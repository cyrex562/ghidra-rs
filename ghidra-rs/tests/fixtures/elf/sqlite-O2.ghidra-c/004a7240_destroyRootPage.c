
void destroyRootPage(long *param_1,int param_2,int param_3)

{
  char cVar1;
  byte bVar2;
  int iVar3;
  long *plVar4;
  long lVar5;
  
  lVar5 = param_1[2];
  if (lVar5 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar5 = sqlite3VdbeCreate(param_1);
    cVar1 = *(char *)((long)param_1 + 0x1f);
  }
  else {
    cVar1 = *(char *)((long)param_1 + 0x1f);
  }
  if (cVar1 == '\0') {
    iVar3 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar3;
  }
  else {
    *(byte *)((long)param_1 + 0x1f) = cVar1 - 1U;
    iVar3 = *(int *)((long)param_1 + (ulong)(byte)(cVar1 - 1U) * 4 + 200);
  }
  if (param_2 < 2) {
    sqlite3ErrorMsg(param_1,"corrupt schema");
  }
  sqlite3VdbeAddOp3(lVar5,0x8e,param_2,iVar3,param_3);
  plVar4 = (long *)param_1[0x14];
  if ((long *)param_1[0x14] == (long *)0x0) {
    plVar4 = param_1;
  }
  *(undefined1 *)((long)plVar4 + 0x21) = 1;
  sqlite3NestedParse(param_1,"UPDATE %Q.sqlite_master SET rootpage=%d WHERE #%d AND rootpage=#%d",
                     *(undefined8 *)((long)param_3 * 0x20 + *(long *)(*param_1 + 0x20)),param_2,
                     iVar3,iVar3);
  if (iVar3 != 0) {
    bVar2 = *(byte *)((long)param_1 + 0x1f);
    if (bVar2 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar2 + 1;
      *(int *)((long)param_1 + (ulong)bVar2 * 4 + 200) = iVar3;
    }
  }
  return;
}

