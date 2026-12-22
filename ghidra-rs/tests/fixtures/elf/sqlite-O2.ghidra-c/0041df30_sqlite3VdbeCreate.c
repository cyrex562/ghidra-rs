
long * sqlite3VdbeCreate(long *param_1)

{
  long lVar1;
  long lVar2;
  long *plVar3;
  ulong uVar4;
  undefined8 *puVar5;
  byte bVar6;
  
  bVar6 = 0;
  lVar1 = *param_1;
  plVar3 = (long *)sqlite3DbMallocRawNN(lVar1,0x130);
  if (plVar3 != (long *)0x0) {
    plVar3[0x12] = 0;
    plVar3[0x25] = 0;
    puVar5 = (undefined8 *)((ulong)(plVar3 + 0x13) & 0xfffffffffffffff8);
    for (uVar4 = (ulong)(((int)plVar3 -
                         (int)(undefined8 *)((ulong)(plVar3 + 0x13) & 0xfffffffffffffff8)) + 0x130U
                        >> 3); uVar4 != 0; uVar4 = uVar4 - 1) {
      *puVar5 = 0;
      puVar5 = puVar5 + (ulong)bVar6 * -2 + 1;
    }
    *plVar3 = lVar1;
    lVar2 = *(long *)(lVar1 + 8);
    if (lVar2 != 0) {
      *(long **)(lVar2 + 8) = plVar3;
    }
    plVar3[2] = lVar2;
    plVar3[1] = 0;
    *(long **)(lVar1 + 8) = plVar3;
    *(undefined4 *)((long)plVar3 + 0x24) = 0x16bceaa5;
    plVar3[3] = (long)param_1;
    param_1[2] = (long)plVar3;
    sqlite3VdbeAddOp3(plVar3,0x3f,0,1,0);
  }
  return plVar3;
}

