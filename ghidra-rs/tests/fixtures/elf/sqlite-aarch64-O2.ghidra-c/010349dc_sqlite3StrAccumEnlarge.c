
int sqlite3StrAccumEnlarge(long *param_1,int param_2)

{
  ulong uVar1;
  byte bVar2;
  uint uVar3;
  ____u8 dest;
  ulong uVar4;
  long lVar5;
  
  if (*(char *)((long)param_1 + 0x1c) != '\0') {
    return 0;
  }
  uVar3 = *(uint *)((long)param_1 + 0x14);
  if (uVar3 == 0) {
    *(undefined1 *)((long)param_1 + 0x1c) = 0x12;
    if ((*param_1 != 0) && (lVar5 = *(long *)(*param_1 + 0x158), lVar5 != 0)) {
      *(undefined4 *)(lVar5 + 0x18) = 0x12;
      *(int *)(lVar5 + 0x30) = *(int *)(lVar5 + 0x30) + 1;
    }
    return (int)param_1[2] + ~*(uint *)(param_1 + 3);
  }
  bVar2 = *(byte *)((long)param_1 + 0x1d);
  if ((bVar2 >> 2 & 1) == 0) {
    dest = (____u8)0x0;
  }
  else {
    dest = (____u8)param_1[1];
  }
  lVar5 = (ulong)*(uint *)(param_1 + 3) + (long)param_2;
  uVar1 = lVar5 + 1 + (ulong)*(uint *)(param_1 + 3);
  if ((long)(ulong)uVar3 < (long)uVar1) {
    uVar1 = lVar5 + 1;
  }
  if ((long)(ulong)uVar3 < (long)uVar1) {
    sqlite3_str_reset(param_1);
    *(undefined1 *)((long)param_1 + 0x1c) = 0x12;
    if (*(int *)((long)param_1 + 0x14) != 0) {
      sqlite3_str_reset(param_1);
    }
    if (*param_1 == 0) {
      return 0;
    }
    lVar5 = *(long *)(*param_1 + 0x158);
    if (lVar5 == 0) {
      return 0;
    }
    *(undefined4 *)(lVar5 + 0x18) = 0x12;
    *(int *)(lVar5 + 0x30) = *(int *)(lVar5 + 0x30) + 1;
    return 0;
  }
  lVar5 = *param_1;
  uVar4 = uVar1 & 0xffffffff;
  *(int *)(param_1 + 2) = (int)uVar1;
  if (lVar5 == 0) {
    dest = (____u8)sqlite3Realloc(dest,uVar4);
LAB_01034b50:
    if (dest == (____u8)0x0) {
      sqlite3_str_reset(param_1);
      *(undefined1 *)((long)param_1 + 0x1c) = 7;
      if (*(int *)((long)param_1 + 0x14) != 0) {
        sqlite3_str_reset(param_1);
      }
      return 0;
    }
    bVar2 = *(byte *)((long)param_1 + 0x1d);
  }
  else {
    if (dest == (____u8)0x0) {
      dest = (____u8)sqlite3DbMallocRawNN(lVar5,uVar4);
      goto LAB_01034b50;
    }
    if (*(____u8 *)(lVar5 + 0x1e8) <= dest) {
LAB_01034b40:
      dest = (____u8)dbReallocFinish(lVar5,dest);
      goto LAB_01034b50;
    }
    if (dest < *(____u8 *)(lVar5 + 0x1d8)) {
      if ((dest < *(____u8 *)(lVar5 + 0x1e0)) || (*(ushort *)(lVar5 + 0x19e) < uVar4))
      goto LAB_01034b40;
    }
    else if (0x80 < uVar4) goto LAB_01034b40;
  }
  if (((bVar2 >> 2 & 1) == 0) && (*(uint *)(param_1 + 3) != 0)) {
    memcpyFast(dest,(____const_u8)param_1[1],(ulong)*(uint *)(param_1 + 3));
  }
  lVar5 = *param_1;
  param_1[1] = (long)dest;
  if ((lVar5 != 0) && (dest < *(____u8 *)(lVar5 + 0x1e8))) {
    if (*(____u8 *)(lVar5 + 0x1d8) <= dest) {
      uVar3 = 0x80;
      goto LAB_01034bb0;
    }
    if (*(____u8 *)(lVar5 + 0x1e0) <= dest) {
      uVar3 = (uint)*(ushort *)(lVar5 + 0x19e);
      goto LAB_01034bb0;
    }
  }
  uVar3 = (*DAT_01118580)();
LAB_01034bb0:
  *(uint *)(param_1 + 2) = uVar3;
  *(byte *)((long)param_1 + 0x1d) = *(byte *)((long)param_1 + 0x1d) | 4;
  return param_2;
}

