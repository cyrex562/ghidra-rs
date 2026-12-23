
ulong * sqlite3IdListAppend(long *param_1,ulong *param_2,undefined8 *param_3)

{
  byte bVar1;
  int iVar2;
  ____u8 dest;
  undefined8 *puVar3;
  ulong uVar4;
  byte bVar5;
  long lVar6;
  ulong uVar7;
  ____const_u8 src;
  ulong uVar8;
  undefined8 uVar9;
  
  lVar6 = *param_1;
  if (param_2 == (ulong *)0x0) {
    if (lVar6 == 0) {
      param_2 = (ulong *)sqlite3Malloc(0x10);
    }
    else {
      param_2 = (ulong *)sqlite3DbMallocRawNN(lVar6,0x10);
    }
    if (param_2 == (ulong *)0x0) {
      return (ulong *)0x0;
    }
    uVar7 = 0;
    *param_2 = 0;
    param_2[1] = 0;
  }
  else {
    uVar7 = *param_2;
  }
  iVar2 = (int)param_2[1];
  uVar8 = (ulong)iVar2;
  if ((uVar8 & uVar8 - 1) != 0) goto LAB_01094570;
  uVar4 = 0x10;
  if (iVar2 != 0) {
    uVar4 = uVar8 << 5;
  }
  if (uVar7 == 0) {
    uVar4 = sqlite3DbMallocRawNN(lVar6,uVar4);
joined_r0x010946c0:
    if (uVar4 == 0) {
      *param_2 = uVar7;
      goto LAB_010946e4;
    }
  }
  else {
    if (*(ulong *)(lVar6 + 0x1e8) <= uVar7) {
LAB_010946d0:
      uVar4 = dbReallocFinish(lVar6,uVar7);
      goto joined_r0x010946c0;
    }
    if (*(ulong *)(lVar6 + 0x1d8) <= uVar7) {
      if (uVar4 < 0x81) goto LAB_01094570;
      goto LAB_010946d0;
    }
    if ((uVar7 < *(ulong *)(lVar6 + 0x1e0)) || (*(ushort *)(lVar6 + 0x19e) < uVar4))
    goto LAB_010946d0;
LAB_01094570:
    uVar4 = uVar7;
  }
  puVar3 = (undefined8 *)(uVar4 + uVar8 * 0x10);
  *puVar3 = 0;
  puVar3[1] = 0;
  *param_2 = uVar4;
  *(int *)(param_2 + 1) = (int)param_2[1] + 1;
  if (-1 < iVar2) {
    if ((param_3 == (undefined8 *)0x0) || (src = (____const_u8)*param_3, src == (____const_u8)0x0))
    {
      dest = (____u8)0x0;
    }
    else {
      uVar7 = (ulong)*(uint *)(param_3 + 1);
      dest = (____u8)sqlite3DbMallocRawNN(lVar6,uVar7 + 1);
      if (dest != (____u8)0x0) {
        memcpyFast(dest,src,uVar7);
        dest[uVar7] = 0;
        bVar5 = *dest;
        if ((char)sqlite3CtypeMap[bVar5] < '\0') {
          uVar7 = 0;
          bVar1 = 0x5d;
          if (bVar5 != 0x5b) {
            bVar1 = bVar5;
          }
          uVar4 = 1;
          while( true ) {
            bVar5 = dest[(int)uVar4];
            if ((dest[(int)uVar4] == bVar1) &&
               (uVar4 = (long)(int)uVar4 + 1, bVar5 = bVar1, dest[uVar4] != bVar1)) break;
            dest[uVar7] = bVar5;
            uVar7 = uVar7 + 1;
            uVar4 = (ulong)((int)uVar4 + 1);
          }
          dest[uVar7 & 0xffffffff] = 0;
        }
      }
    }
    *(____u8 *)(*param_2 + uVar8 * 0x10) = dest;
    if (dest == (____u8)0x0) {
      return param_2;
    }
    if ((*(byte *)((long)param_1 + 0x10c) < 4) && (*(byte *)((long)param_1 + 0x10c) != 2)) {
      return param_2;
    }
    if (*param_1 == 0) {
      puVar3 = (undefined8 *)sqlite3Malloc(0x20);
    }
    else {
      puVar3 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x20);
    }
    if (puVar3 == (undefined8 *)0x0) {
      return param_2;
    }
    puVar3[2] = 0;
    puVar3[3] = 0;
    *puVar3 = dest;
    puVar3[1] = 0;
    uVar9 = *param_3;
    puVar3[2] = param_3[1];
    puVar3[1] = uVar9;
    lVar6 = param_1[0x31];
    param_1[0x31] = (long)puVar3;
    puVar3[3] = lVar6;
    return param_2;
  }
LAB_010946e4:
  sqlite3IdListDelete(lVar6,param_2);
  return (ulong *)0x0;
}

