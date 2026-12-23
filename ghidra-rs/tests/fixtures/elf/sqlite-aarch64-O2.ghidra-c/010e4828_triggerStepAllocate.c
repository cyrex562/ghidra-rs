
____u8 triggerStepAllocate(long *param_1,u8 param_2,undefined8 *param_3,long param_4,int param_5)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  ____u8 dest;
  ____u8 puVar4;
  undefined8 *puVar5;
  int iVar6;
  ulong uVar7;
  byte bVar8;
  long lVar9;
  undefined8 uVar10;
  ____const_u8 src;
  usize len;
  ulong uVar11;
  
  lVar9 = *param_1;
  uVar11 = (ulong)*(uint *)(param_3 + 1);
  if (lVar9 == 0) {
    dest = (____u8)sqlite3Malloc(uVar11 + 0x61);
  }
  else {
    dest = (____u8)sqlite3DbMallocRawNN(lVar9,uVar11 + 0x61);
  }
  if (dest != (____u8)0x0) {
    fastMemset(dest,0,uVar11 + 0x61);
    puVar4 = dest + 0x60;
    memcpyFast(dest + 0x60,(____const_u8)*param_3,(ulong)*(uint *)(param_3 + 1));
    bVar8 = dest[0x60];
    if ((char)sqlite3CtypeMap[bVar8] < '\0') {
      uVar11 = 0;
      bVar1 = 0x5d;
      if (bVar8 != 0x5b) {
        bVar1 = bVar8;
      }
      uVar7 = 1;
      while( true ) {
        bVar8 = puVar4[(int)uVar7];
        if ((puVar4[(int)uVar7] == bVar1) &&
           (uVar7 = (long)(int)uVar7 + 1, bVar8 = bVar1, puVar4[uVar7] != bVar1)) break;
        puVar4[uVar11] = bVar8;
        uVar11 = uVar11 + 1;
        uVar7 = (ulong)((int)uVar7 + 1);
      }
      puVar4[uVar11 & 0xffffffff] = 0;
    }
    src = (____const_u8)(param_4 + -1);
    *(____u8 *)(dest + 0x18) = puVar4;
    uVar11 = (ulong)((param_5 - (int)param_4) + 1);
    *dest = param_2;
    do {
      src = src + 1;
      uVar2 = (int)uVar11 - 1;
      uVar11 = (ulong)uVar2;
    } while ((sqlite3CtypeMap[*src] & 1) != 0);
    if (0 < (int)uVar2) {
      do {
        if ((sqlite3CtypeMap[src[uVar11 - 1]] & 1) == 0) goto LAB_010e4958;
        iVar6 = (int)uVar11;
        uVar2 = iVar6 - 1;
        uVar11 = (ulong)uVar2;
      } while (uVar2 != 0 && 0 < iVar6);
      uVar11 = 0;
    }
LAB_010e4958:
    len = (usize)(int)uVar11;
    puVar4 = (____u8)sqlite3DbMallocRawNN(lVar9,len + 1);
    if (puVar4 != (____u8)0x0) {
      memcpyFast(puVar4,src,len);
      puVar4[len] = 0;
      bVar8 = *puVar4;
      pbVar3 = puVar4;
      while (bVar8 != 0) {
        if ((sqlite3CtypeMap[bVar8] & 1) != 0) {
          *pbVar3 = 0x20;
        }
        bVar8 = pbVar3[1];
        pbVar3 = pbVar3 + 1;
      }
    }
    bVar8 = *(byte *)((long)param_1 + 0x10c);
    *(____u8 *)(dest + 0x48) = puVar4;
    if ((1 < bVar8) && (bVar8 != 3)) {
      uVar10 = *(undefined8 *)(dest + 0x18);
      if (*param_1 == 0) {
        puVar5 = (undefined8 *)sqlite3Malloc(0x20);
      }
      else {
        puVar5 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x20);
      }
      if (puVar5 != (undefined8 *)0x0) {
        puVar5[2] = 0;
        puVar5[3] = 0;
        *puVar5 = uVar10;
        puVar5[1] = 0;
        uVar10 = *param_3;
        puVar5[2] = param_3[1];
        puVar5[1] = uVar10;
        lVar9 = param_1[0x31];
        param_1[0x31] = (long)puVar5;
        puVar5[3] = lVar9;
      }
    }
  }
  return dest;
}

