
____u8 sqlite3FindCollSeq(long param_1,ulong param_2,c_char *param_3,int param_4)

{
  uint *puVar1;
  ____u8 puVar2;
  uint uVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  usize uVar7;
  undefined8 *puVar8;
  undefined8 uVar9;
  undefined1 *puVar10;
  uint uVar11;
  ulong uVar12;
  byte *pbVar13;
  byte *pbVar14;
  ____u8 dest;
  
  if (param_3 == (c_char *)0x0) {
    return *(____u8 *)(param_1 + 0x10);
  }
  puVar1 = (uint *)(param_1 + 0x260);
  if (*(long *)(param_1 + 0x270) == 0) {
    uVar11 = *(uint *)(param_1 + 0x264);
  }
  else {
    bVar4 = *param_3;
    if (bVar4 == 0) {
      uVar11 = 0;
    }
    else {
      uVar11 = 0;
      pbVar13 = param_3;
      do {
        pbVar13 = pbVar13 + 1;
        uVar12 = (ulong)bVar4;
        bVar4 = *pbVar13;
        uVar11 = (uVar11 + (byte)sqlite3UpperToLower[uVar12]) * -0x61c8864f;
      } while (bVar4 != 0);
    }
    uVar3 = *puVar1;
    uVar5 = 0;
    if (uVar3 != 0) {
      uVar5 = uVar11 / uVar3;
    }
    puVar1 = (uint *)(*(long *)(param_1 + 0x270) + (ulong)(uVar11 - uVar5 * uVar3) * 0x10);
    uVar11 = *puVar1;
  }
  if (uVar11 != 0) {
    puVar10 = (undefined1 *)(puVar1 + 2);
LAB_0107bcc0:
    puVar10 = *(undefined1 **)puVar10;
    uVar11 = uVar11 - 1;
    pbVar13 = *(byte **)((long)puVar10 + 0x18);
    pbVar14 = param_3;
    do {
      bVar4 = *pbVar13;
      if (bVar4 == *pbVar14) {
        if (bVar4 == 0) goto LAB_0107bc50;
      }
      else if (sqlite3UpperToLower[bVar4] != sqlite3UpperToLower[*pbVar14]) goto LAB_0107bd04;
      pbVar13 = pbVar13 + 1;
      pbVar14 = pbVar14 + 1;
    } while( true );
  }
  puVar10 = findElementWithHash_nullElement;
LAB_0107bc50:
  dest = *(____u8 *)((long)puVar10 + 0x10);
  if ((param_4 == 0) || (dest != (____u8)0x0)) {
    if (dest != (____u8)0x0) {
LAB_0107bde4:
      return dest + (param_2 & 0xff) * 0x28 + -0x28;
    }
  }
  else {
    uVar7 = strlen(param_3);
    uVar12 = uVar7 & 0x3fffffff;
    if (param_1 == 0) {
      dest = (____u8)sqlite3Malloc(uVar12 + 0x79);
    }
    else {
      dest = (____u8)sqlite3DbMallocRawNN(param_1,uVar12 + 0x79);
    }
    if (dest != (____u8)0x0) {
      fastMemset(dest,0,uVar12 + 0x79);
      puVar2 = dest + 0x78;
      *(____u8 *)dest = puVar2;
      dest[8] = 1;
      *(____u8 *)(dest + 0x28) = puVar2;
      *(____u8 *)(dest + 0x50) = puVar2;
      dest[0x30] = 2;
      dest[0x58] = 3;
      memcpyFast(dest + 0x78,param_3,uVar12 + 1);
      puVar8 = (undefined8 *)sqlite3HashInsert(param_1 + 0x260,dest + 0x78,dest);
      if (puVar8 == (undefined8 *)0x0) goto LAB_0107bde4;
      if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
        *(undefined1 *)(param_1 + 99) = 1;
        if (0 < *(int *)(param_1 + 0xdc)) {
          *(undefined4 *)(param_1 + 400) = 1;
        }
        *(undefined2 *)(param_1 + 0x19c) = 0;
        *(int *)(param_1 + 0x198) = *(int *)(param_1 + 0x198) + 1;
        if (*(long *)(param_1 + 0x158) != 0) {
          *(undefined4 *)(*(long *)(param_1 + 0x158) + 0x18) = 7;
        }
      }
      if (*(long *)(param_1 + 0x2f8) == 0) {
        if (puVar8 < *(undefined8 **)(param_1 + 0x1e8)) {
          if (*(undefined8 **)(param_1 + 0x1d8) <= puVar8) {
            uVar9 = *(undefined8 *)(param_1 + 0x1d0);
            *(undefined8 **)(param_1 + 0x1d0) = puVar8;
            *puVar8 = uVar9;
            return (____u8)0x0;
          }
          if (*(undefined8 **)(param_1 + 0x1e0) <= puVar8) {
            uVar9 = *(undefined8 *)(param_1 + 0x1c0);
            *(undefined8 **)(param_1 + 0x1c0) = puVar8;
            *puVar8 = uVar9;
            return (____u8)0x0;
          }
        }
        if (sqlite3Config != 0) {
          iVar6 = (*DAT_01118580)(puVar8);
          sqlite3Stat = sqlite3Stat - iVar6;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar8);
      }
      else {
        measureAllocationSize(param_1,puVar8);
      }
    }
  }
  return (____u8)0x0;
LAB_0107bd04:
  if (uVar11 == 0) goto code_r0x0107bd08;
  goto LAB_0107bcc0;
code_r0x0107bd08:
  puVar10 = findElementWithHash_nullElement;
  goto LAB_0107bc50;
}

