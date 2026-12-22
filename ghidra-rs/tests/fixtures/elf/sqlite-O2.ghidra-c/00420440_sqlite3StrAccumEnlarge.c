
int sqlite3StrAccumEnlarge(long *param_1,int param_2)

{
  ulong uVar1;
  byte bVar2;
  uint uVar3;
  void *__dest;
  ulong uVar4;
  long lVar5;
  long lVar6;
  
  if (*(char *)((long)param_1 + 0x1c) != '\0') {
    return 0;
  }
  uVar3 = *(uint *)((long)param_1 + 0x14);
  if (uVar3 == 0) {
    *(undefined1 *)((long)param_1 + 0x1c) = 0x12;
    if ((*param_1 != 0) && (lVar6 = *(long *)(*param_1 + 0x158), lVar6 != 0)) {
      *(int *)(lVar6 + 0x30) = *(int *)(lVar6 + 0x30) + 1;
      *(undefined4 *)(lVar6 + 0x18) = 0x12;
    }
    return ((int)param_1[2] + -1) - (int)param_1[3];
  }
  lVar6 = 0;
  bVar2 = *(byte *)((long)param_1 + 0x1d);
  if ((bVar2 & 4) != 0) {
    lVar6 = param_1[1];
  }
  lVar5 = *param_1;
  uVar1 = (ulong)*(uint *)(param_1 + 3) + 1 + (long)param_2;
  uVar4 = *(uint *)(param_1 + 3) + uVar1;
  if (((long)(ulong)uVar3 < (long)uVar4) && (uVar4 = uVar1, (long)(ulong)uVar3 < (long)uVar1)) {
    if ((bVar2 & 4) == 0) {
      *(undefined4 *)(param_1 + 2) = 0;
      *(undefined4 *)(param_1 + 3) = 0;
      param_1[1] = 0;
      *(undefined1 *)((long)param_1 + 0x1c) = 0x12;
    }
    else {
      if (param_1[1] == 0) {
        *(undefined4 *)(param_1 + 2) = 0;
        *(byte *)((long)param_1 + 0x1d) = bVar2 & 0xfb;
        *(undefined4 *)(param_1 + 3) = 0;
        *(undefined1 *)((long)param_1 + 0x1c) = 0x12;
      }
      else {
        sqlite3DbFreeNN(lVar5,param_1[1]);
        *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) & 0xfb;
        *(undefined4 *)(param_1 + 2) = 0;
        lVar5 = *param_1;
        *(undefined4 *)(param_1 + 3) = 0;
        param_1[1] = 0;
        *(undefined1 *)((long)param_1 + 0x1c) = 0x12;
        if (*(int *)((long)param_1 + 0x14) == 0) goto LAB_0042052b;
      }
      if ((*(byte *)((long)param_1 + 0x1d) & 4) != 0) {
        *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) & 0xfb;
      }
    }
LAB_0042052b:
    if ((lVar5 != 0) && (lVar6 = *(long *)(lVar5 + 0x158), lVar6 != 0)) {
      *(int *)(lVar6 + 0x30) = *(int *)(lVar6 + 0x30) + 1;
      *(undefined4 *)(lVar6 + 0x18) = 0x12;
    }
    return 0;
  }
  *(int *)(param_1 + 2) = (int)uVar4;
  if (lVar5 == 0) {
    __dest = (void *)sqlite3Realloc(lVar6,uVar4 & 0xffffffff);
  }
  else {
    __dest = (void *)sqlite3DbRealloc(lVar5,lVar6);
  }
  bVar2 = *(byte *)((long)param_1 + 0x1d);
  if (__dest == (void *)0x0) {
    if ((bVar2 & 4) != 0) {
      if (param_1[1] != 0) {
        sqlite3DbFreeNN(*param_1);
        bVar2 = *(byte *)((long)param_1 + 0x1d);
      }
      *(byte *)((long)param_1 + 0x1d) = bVar2 & 0xfb;
    }
    *(undefined4 *)(param_1 + 2) = 0;
    *(undefined4 *)(param_1 + 3) = 0;
    param_1[1] = 0;
    *(undefined1 *)((long)param_1 + 0x1c) = 7;
    if (*(int *)((long)param_1 + 0x14) == 0) {
      return 0;
    }
    if ((*(byte *)((long)param_1 + 0x1d) & 4) == 0) {
      return 0;
    }
    *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) & 0xfb;
    return 0;
  }
  if (((bVar2 & 4) == 0) && (*(uint *)(param_1 + 3) != 0)) {
    __dest = memcpy(__dest,(void *)param_1[1],(ulong)*(uint *)(param_1 + 3));
  }
  lVar6 = *param_1;
  param_1[1] = (long)__dest;
  if ((lVar6 != 0) && (__dest < *(void **)(lVar6 + 0x1e8))) {
    uVar3 = 0x80;
    if (*(void **)(lVar6 + 0x1d8) <= __dest) goto LAB_004204eb;
    if (*(void **)(lVar6 + 0x1e0) <= __dest) {
      uVar3 = (uint)*(ushort *)(lVar6 + 0x19e);
      goto LAB_004204eb;
    }
  }
  uVar3 = (*DAT_004d9198)();
LAB_004204eb:
  *(uint *)(param_1 + 2) = uVar3;
  *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) | 4;
  return param_2;
}

