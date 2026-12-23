
void destroyRootPage(long *param_1,int param_2,uint param_3)

{
  long *plVar1;
  int iVar2;
  int iVar3;
  char cVar4;
  byte bVar5;
  undefined8 uVar6;
  undefined4 *puVar7;
  long lVar8;
  
  lVar8 = param_1[2];
  if (lVar8 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar8 = sqlite3VdbeCreate(param_1);
    cVar4 = *(char *)((long)param_1 + 0x1f);
  }
  else {
    cVar4 = *(char *)((long)param_1 + 0x1f);
  }
  if (cVar4 == '\0') {
    iVar3 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar3;
  }
  else {
    *(byte *)((long)param_1 + 0x1f) = cVar4 - 1U;
    iVar3 = *(int *)((long)param_1 + (ulong)(byte)(cVar4 - 1U) * 4 + 200);
  }
  if (param_2 < 2) {
    sqlite3ErrorMsg(param_1,"corrupt schema");
  }
  iVar2 = *(int *)(lVar8 + 0x98);
  if (iVar2 < *(int *)(lVar8 + 0x9c)) {
    puVar7 = (undefined4 *)(*(long *)(lVar8 + 0x90) + (long)iVar2 * 0x18);
    *(int *)(lVar8 + 0x98) = iVar2 + 1;
    *puVar7 = 0x8e;
    puVar7[1] = param_2;
    puVar7[2] = iVar3;
    puVar7[3] = param_3;
    *(undefined8 *)(puVar7 + 4) = 0;
  }
  else {
    growOp3(lVar8,0x8e,param_2,iVar3,(ulong)param_3);
  }
  plVar1 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar1 = (long *)param_1[0x14];
  }
  uVar6 = *(undefined8 *)
           (*(long *)(*param_1 + 0x20) +
           (-(ulong)(param_3 >> 0x1f) & 0xffffffe000000000 | (ulong)param_3 << 5));
  *(undefined1 *)((long)plVar1 + 0x21) = 1;
  sqlite3NestedParse(param_1,"UPDATE %Q.sqlite_master SET rootpage=%d WHERE #%d AND rootpage=#%d",
                     uVar6,param_2,iVar3,iVar3);
  if (iVar3 != 0) {
    bVar5 = *(byte *)((long)param_1 + 0x1f);
    if (bVar5 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar5 + 1;
      *(int *)((long)param_1 + (ulong)bVar5 * 4 + 200) = iVar3;
    }
  }
  return;
}

