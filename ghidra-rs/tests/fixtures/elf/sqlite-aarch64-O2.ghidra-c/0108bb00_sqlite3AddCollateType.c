
void sqlite3AddCollateType(long *param_1,undefined8 *param_2)

{
  undefined8 *puVar1;
  byte bVar2;
  undefined1 uVar3;
  char cVar4;
  ushort uVar5;
  short sVar6;
  int iVar7;
  ____u8 dest;
  long lVar8;
  usize uVar9;
  c_char *pcVar10;
  undefined8 uVar11;
  ulong uVar12;
  byte bVar13;
  long lVar14;
  ____const_u8 src;
  long lVar15;
  ulong uVar16;
  long lVar17;
  
  lVar17 = param_1[0x27];
  if (lVar17 == 0) {
    return;
  }
  if (1 < *(byte *)((long)param_1 + 0x10c)) {
    return;
  }
  if (param_2 == (undefined8 *)0x0) {
    return;
  }
  src = (____const_u8)*param_2;
  if (src == (____const_u8)0x0) {
    return;
  }
  lVar14 = *param_1;
  uVar16 = (ulong)*(uint *)(param_2 + 1);
  sVar6 = *(short *)(lVar17 + 0x36);
  dest = (____u8)sqlite3DbMallocRawNN(lVar14,uVar16 + 1);
  if (dest == (____u8)0x0) {
    return;
  }
  memcpyFast(dest,src,uVar16);
  dest[uVar16] = 0;
  bVar13 = *dest;
  if ((char)sqlite3CtypeMap[bVar13] < '\0') {
    uVar16 = 0;
    bVar2 = 0x5d;
    if (bVar13 != 0x5b) {
      bVar2 = bVar13;
    }
    uVar12 = 1;
    while( true ) {
      bVar13 = dest[(int)uVar12];
      if ((dest[(int)uVar12] == bVar2) &&
         (uVar12 = (long)(int)uVar12 + 1, bVar13 = bVar2, dest[uVar12] != bVar2)) break;
      dest[uVar16] = bVar13;
      uVar16 = uVar16 + 1;
      uVar12 = (ulong)((int)uVar12 + 1);
    }
    dest[uVar16 & 0xffffffff] = 0;
  }
  lVar8 = *param_1;
  uVar3 = *(undefined1 *)(lVar8 + 0x60);
  cVar4 = *(char *)(lVar8 + 0xc5);
  lVar8 = sqlite3FindCollSeq(lVar8,uVar3,dest,cVar4);
  if (cVar4 == '\0') {
    if ((lVar8 == 0) || (*(long *)(lVar8 + 0x18) == 0)) {
      lVar8 = sqlite3GetCollSeq(param_1,uVar3,lVar8,dest);
      goto LAB_0108bc14;
    }
LAB_0108bc18:
    lVar15 = (long)sVar6 + -1;
    sqlite3ColumnSetColl(lVar14,*(long *)(lVar17 + 8) + lVar15 * 0x10,dest);
    for (lVar8 = *(long *)(lVar17 + 0x10); lVar8 != 0; lVar8 = *(long *)(lVar8 + 0x28)) {
      if ((int)lVar15 == (int)**(short **)(lVar8 + 8)) {
        puVar1 = (undefined8 *)(*(long *)(lVar17 + 8) + lVar15 * 0x10);
        uVar5 = *(ushort *)((long)puVar1 + 0xe);
        if ((uVar5 >> 9 & 1) == 0) {
          pcVar10 = (c_char *)0x0;
        }
        else {
          pcVar10 = (c_char *)*puVar1;
          uVar9 = strlen(pcVar10);
          pcVar10 = pcVar10 + uVar9;
          if ((uVar5 >> 2 & 1) != 0) {
            uVar9 = strlen(pcVar10 + 1);
            pcVar10 = pcVar10 + uVar9 + 1;
          }
          pcVar10 = pcVar10 + 1;
        }
        **(long **)(lVar8 + 0x40) = (long)pcVar10;
      }
    }
  }
  else {
LAB_0108bc14:
    if (lVar8 != 0) goto LAB_0108bc18;
  }
  if (lVar14 != 0) {
    if (*(long *)(lVar14 + 0x2f8) != 0) {
      measureAllocationSize(lVar14,dest);
      return;
    }
    if (dest < *(____u8 *)(lVar14 + 0x1e8)) {
      if (dest < *(____u8 *)(lVar14 + 0x1d8)) {
        if (dest < *(____u8 *)(lVar14 + 0x1e0)) goto LAB_0108bcec;
        uVar11 = *(undefined8 *)(lVar14 + 0x1c0);
        *(____u8 *)(lVar14 + 0x1c0) = dest;
      }
      else {
        uVar11 = *(undefined8 *)(lVar14 + 0x1d0);
        *(____u8 *)(lVar14 + 0x1d0) = dest;
      }
      *(undefined8 *)dest = uVar11;
      return;
    }
  }
LAB_0108bcec:
  if (sqlite3Config != 0) {
    iVar7 = (*DAT_01118580)(dest);
    sqlite3Stat = sqlite3Stat - iVar7;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x0108bd48. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(dest);
  return;
}

