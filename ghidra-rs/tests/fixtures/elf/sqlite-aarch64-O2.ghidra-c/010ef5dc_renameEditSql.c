
undefined8 renameEditSql(long *param_1,ulong *param_2,c_char *param_3,c_char *param_4,int param_5)

{
  uint uVar1;
  byte bVar2;
  undefined8 *puVar3;
  char *pcVar4;
  ulong *puVar5;
  int iVar6;
  usize uVar7;
  usize uVar8;
  ____u8 dest;
  ____const_u8 src;
  undefined8 *puVar9;
  ulong *puVar10;
  ulong uVar11;
  byte bVar12;
  uint uVar13;
  long lVar14;
  long lVar15;
  undefined8 uVar16;
  c_char *src_00;
  int iVar17;
  ulong uVar18;
  undefined8 *puVar19;
  uint uVar20;
  ____u8 dest_00;
  ____u8 s;
  uint local_8c;
  uint local_84;
  c_char *local_80;
  
  if (param_4 == (c_char *)0x0) {
    local_8c = 0;
  }
  else {
    uVar7 = strlen(param_4);
    local_8c = (uint)uVar7 & 0x3fffffff;
  }
  uVar7 = strlen(param_3);
  uVar18 = uVar7 & 0x3fffffff;
  lVar15 = *(long *)(*param_1 + 0x28);
  if (param_4 == (c_char *)0x0) {
    uVar11 = uVar18 << 1 | 1;
    uVar8 = uVar11 * 3;
    if (lVar15 == 0) {
      dest = (____u8)sqlite3Malloc(uVar8);
    }
    else {
      dest = (____u8)sqlite3DbMallocRawNN(lVar15,uVar8);
    }
    if (dest == (____u8)0x0) {
      return 7;
    }
    fastMemset(dest,0,uVar8);
    dest_00 = dest + uVar11;
    local_80 = (c_char *)0x0;
    local_84 = 0;
    s = dest + uVar18 * 4 + 2;
  }
  else {
    local_80 = (c_char *)sqlite3MPrintf(lVar15,"\"%w\" ",param_4);
    if (local_80 == (c_char *)0x0) {
      return 7;
    }
    uVar8 = strlen(local_80);
    local_84 = ((uint)uVar8 & 0x3fffffff) - 1;
    lVar14 = uVar18 + (long)(int)param_2[1] * (long)(int)local_84;
    if (lVar15 == 0) {
      dest = (____u8)sqlite3Malloc(lVar14 + 1);
    }
    else {
      dest = (____u8)sqlite3DbMallocRawNN(lVar15,lVar14 + 1);
    }
    if (dest == (____u8)0x0) {
      uVar16 = 7;
      goto LAB_010efa80;
    }
    fastMemset(dest,0,lVar14 + 1);
    dest_00 = (____u8)0x0;
    s = (c_char *)0x0;
  }
  memcpyFast(dest,param_3,uVar7 & 0x3fffffff);
  puVar19 = (undefined8 *)*param_2;
  if (puVar19 != (undefined8 *)0x0) {
    uVar13 = (uint)uVar7 & 0x3fffffff;
    iVar6 = uVar13 << 1;
    do {
      puVar9 = (undefined8 *)puVar19[3];
      for (; puVar9 != (undefined8 *)0x0; puVar9 = (undefined8 *)puVar9[3]) {
        puVar3 = puVar9;
        if ((ulong)puVar9[1] <= (ulong)puVar19[1]) {
          puVar3 = puVar19;
        }
        puVar19 = puVar3;
      }
      puVar5 = param_2;
      do {
        puVar10 = puVar5;
        puVar9 = (undefined8 *)*puVar10;
        puVar5 = puVar9 + 3;
      } while (puVar9 != puVar19);
      src = (____const_u8)puVar19[1];
      *puVar10 = puVar19[3];
      if (param_4 == (c_char *)0x0) {
        memcpyFast(dest_00,src,(ulong)*(uint *)(puVar19 + 2));
        dest_00[*(uint *)(puVar19 + 2)] = 0;
        bVar12 = *dest_00;
        if ((char)sqlite3CtypeMap[bVar12] < '\0') {
          uVar18 = 0;
          bVar2 = 0x5d;
          if (bVar12 != 0x5b) {
            bVar2 = bVar12;
          }
          uVar11 = 1;
          while( true ) {
            bVar12 = dest_00[(int)uVar11];
            if ((dest_00[(int)uVar11] == bVar2) &&
               (uVar11 = (long)(int)uVar11 + 1, bVar12 = bVar2, dest_00[uVar11] != bVar2)) break;
            dest_00[uVar18] = bVar12;
            uVar18 = uVar18 + 1;
            uVar11 = (ulong)((int)uVar11 + 1);
          }
          dest_00[uVar18 & 0xffffffff] = 0;
        }
        pcVar4 = " ";
        if (*(char *)(puVar19[1] + (ulong)*(uint *)(puVar19 + 2)) != '\'') {
          pcVar4 = "";
        }
        sqlite3_snprintf(iVar6,s,&DAT_01001f8c,dest_00,pcVar4);
        if (s == (c_char *)0x0) {
          uVar20 = 0;
          src_00 = (____const_u8)0x0;
        }
        else {
          uVar7 = strlen(s);
          uVar20 = (uint)uVar7 & 0x3fffffff;
          src_00 = s;
        }
      }
      else if ((param_5 != 0) ||
              (src_00 = param_4, uVar20 = local_8c, (sqlite3CtypeMap[*src] & 0x46) == 0)) {
        uVar20 = local_84;
        if (src[*(uint *)(puVar19 + 2)] == 0x22) {
          uVar20 = local_84 + 1;
        }
        src_00 = local_80;
      }
      iVar17 = (int)puVar19[1] - (int)param_3;
      if (*(uint *)(puVar19 + 2) != uVar20) {
        uVar1 = *(uint *)(puVar19 + 2) + iVar17;
        memmoveFast(dest + (uVar20 + iVar17),dest + uVar1,(ulong)(uVar13 - uVar1));
        uVar13 = (uVar20 - *(int *)(puVar19 + 2)) + uVar13;
        dest[(int)uVar13] = 0;
      }
      memcpyFast(dest + iVar17,src_00,(ulong)uVar20);
      if (lVar15 == 0) {
LAB_010ef930:
        if (sqlite3Config != 0) {
          iVar17 = (*DAT_01118580)(puVar19);
          sqlite3Stat = sqlite3Stat - iVar17;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(puVar19);
      }
      else if (*(long *)(lVar15 + 0x2f8) == 0) {
        if (*(undefined8 **)(lVar15 + 0x1e8) <= puVar19) goto LAB_010ef930;
        if (puVar19 < *(undefined8 **)(lVar15 + 0x1d8)) {
          if (puVar19 < *(undefined8 **)(lVar15 + 0x1e0)) goto LAB_010ef930;
          uVar16 = *(undefined8 *)(lVar15 + 0x1c0);
          *(undefined8 **)(lVar15 + 0x1c0) = puVar19;
          *puVar19 = uVar16;
        }
        else {
          uVar16 = *(undefined8 *)(lVar15 + 0x1d0);
          *(undefined8 **)(lVar15 + 0x1d0) = puVar19;
          *puVar19 = uVar16;
        }
      }
      else {
        measureAllocationSize(lVar15,puVar19);
      }
      puVar19 = (undefined8 *)*param_2;
    } while (puVar19 != (undefined8 *)0x0);
  }
  setResultStrOrError(param_1,dest,0xffffffff,1,0xffffffffffffffff);
  if (lVar15 == 0) {
LAB_010efa2c:
    if (sqlite3Config != 0) {
      iVar6 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar6;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(dest);
  }
  else if (*(long *)(lVar15 + 0x2f8) == 0) {
    if (*(____u8 *)(lVar15 + 0x1e8) <= dest) goto LAB_010efa2c;
    if (dest < *(____u8 *)(lVar15 + 0x1d8)) {
      if (dest < *(____u8 *)(lVar15 + 0x1e0)) goto LAB_010efa2c;
      uVar16 = *(undefined8 *)(lVar15 + 0x1c0);
      *(____u8 *)(lVar15 + 0x1c0) = dest;
      *(undefined8 *)dest = uVar16;
    }
    else {
      uVar16 = *(undefined8 *)(lVar15 + 0x1d0);
      *(____u8 *)(lVar15 + 0x1d0) = dest;
      *(undefined8 *)dest = uVar16;
    }
  }
  else {
    measureAllocationSize(lVar15,dest);
  }
  uVar16 = 0;
  if (local_80 == (c_char *)0x0) {
    return 0;
  }
LAB_010efa80:
  if (sqlite3Config != 0) {
    iVar6 = (*DAT_01118580)(local_80);
    sqlite3Stat = sqlite3Stat - iVar6;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
  (*DAT_01118570)(local_80);
  return uVar16;
}

