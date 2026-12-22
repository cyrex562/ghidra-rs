
ulong whereClauseInsert(undefined8 *param_1,long param_2,ushort param_3)

{
  long lVar1;
  short sVar2;
  int iVar3;
  void *__dest;
  uint uVar4;
  ulong uVar5;
  long *plVar6;
  undefined8 *__src;
  ulong uVar7;
  
  uVar4 = *(uint *)((long)param_1 + 0x14);
  __src = (undefined8 *)param_1[4];
  if ((int)uVar4 < *(int *)(param_1 + 3)) goto LAB_00416e28;
  lVar1 = **(long **)*param_1;
  __dest = (void *)sqlite3DbMallocRawNN(lVar1,(long)*(int *)(param_1 + 3) * 0x70);
  param_1[4] = __dest;
  if (__dest == (void *)0x0) {
    if ((param_2 != 0) && ((param_3 & 1) != 0)) {
      sqlite3ExprDeleteNN(lVar1,param_2);
    }
    param_1[4] = __src;
    return 0;
  }
  memcpy(__dest,__src,(long)*(int *)((long)param_1 + 0x14) * 0x38);
  if ((__src != param_1 + 5) && (__src != (undefined8 *)0x0)) {
    sqlite3DbFreeNN(lVar1,__src);
  }
  __src = (undefined8 *)param_1[4];
  if ((lVar1 == 0) || (*(undefined8 **)(lVar1 + 0x1e8) <= __src)) {
LAB_00416f5b:
    iVar3 = (*DAT_004d9198)(__src);
    __src = (undefined8 *)param_1[4];
    uVar4 = (uint)((ulong)(long)iVar3 / 0x38);
  }
  else {
    uVar4 = 2;
    if (__src < *(undefined8 **)(lVar1 + 0x1d8)) {
      if (__src < *(undefined8 **)(lVar1 + 0x1e0)) goto LAB_00416f5b;
      uVar4 = (*(ushort *)(lVar1 + 0x19e) >> 3) / 7;
    }
  }
  *(uint *)(param_1 + 3) = uVar4;
  uVar4 = *(uint *)((long)param_1 + 0x14);
LAB_00416e28:
  uVar7 = (ulong)uVar4;
  *(uint *)((long)param_1 + 0x14) = uVar4 + 1;
  plVar6 = __src + (long)(int)uVar4 * 7;
  if (param_2 == 0) {
    param_2 = 0;
    *(undefined2 *)(plVar6 + 2) = 1;
  }
  else {
    uVar5 = (ulong)*(uint *)(param_2 + 4);
    sVar2 = 1;
    if ((*(uint *)(param_2 + 4) & 0x40000) != 0) {
      sVar2 = sqlite3LogEst((long)*(int *)(param_2 + 0x2c));
      sVar2 = sVar2 + -0x10e;
    }
    *(short *)(plVar6 + 2) = sVar2;
    while ((uVar5 & 0x41000) != 0) {
      if ((uVar5 & 0x40000) != 0) {
        param_2 = *(long *)(*(long *)(param_2 + 0x20) + 8);
        if (param_2 != 0) goto LAB_00416e6d;
LAB_00416e89:
        param_2 = 0;
        break;
      }
      param_2 = *(long *)(param_2 + 0x10);
      if (param_2 == 0) goto LAB_00416e89;
LAB_00416e6d:
      uVar5 = (ulong)*(uint *)(param_2 + 4);
    }
  }
  *plVar6 = param_2;
  *(ushort *)((long)plVar6 + 0x12) = param_3;
  plVar6[1] = (long)param_1;
  *(undefined4 *)((long)plVar6 + 0x34) = 0;
  *(undefined1 (*) [16])((long)plVar6 + 0x14) = (undefined1  [16])0x0;
  *(undefined1 (*) [16])((long)plVar6 + 0x24) = (undefined1  [16])0x0;
  return uVar7 & 0xffffffff;
}

