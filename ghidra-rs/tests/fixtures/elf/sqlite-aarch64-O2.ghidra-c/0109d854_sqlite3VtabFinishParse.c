
void sqlite3VtabFinishParse(long *param_1,int *param_2)

{
  uint *puVar1;
  int iVar2;
  byte bVar3;
  char cVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  ____u8 dest;
  undefined8 uVar9;
  c_char *s;
  byte *pbVar10;
  int *piVar11;
  undefined1 *puVar12;
  uint uVar13;
  undefined4 *puVar14;
  uint uVar15;
  byte *pbVar16;
  ulong uVar17;
  char cVar18;
  byte *pbVar19;
  undefined8 *puVar20;
  long lVar21;
  ____const_u8 src;
  long lVar22;
  usize uVar23;
  long *plVar24;
  long *plVar25;
  undefined8 *puVar26;
  
  puVar20 = (undefined8 *)param_1[0x27];
  if (puVar20 == (undefined8 *)0x0) {
    return;
  }
  src = (____const_u8)param_1[0x2b];
  lVar21 = *param_1;
  if (src != (____const_u8)0x0) {
    uVar23 = (usize)(int)param_1[0x2c];
    dest = (____u8)sqlite3DbMallocRawNN(lVar21,uVar23 + 1);
    if (dest != (____u8)0x0) {
      memcpyFast(dest,src,uVar23);
      dest[uVar23] = 0;
    }
    addModuleArgument(param_1,puVar20,dest);
  }
  param_1[0x2b] = 0;
  if (*(int *)(puVar20 + 8) < 1) {
    return;
  }
  if (*(char *)(lVar21 + 0xc5) != '\0') {
    puVar1 = (uint *)(lVar21 + 0x218);
    pbVar10 = *(byte **)puVar20[9];
    if (*(long *)(lVar21 + 0x228) == 0) {
      uVar15 = *(uint *)(lVar21 + 0x21c);
    }
    else {
      bVar3 = *pbVar10;
      if (bVar3 == 0) {
        uVar15 = 0;
      }
      else {
        uVar15 = 0;
        pbVar19 = pbVar10;
        do {
          pbVar19 = pbVar19 + 1;
          uVar17 = (ulong)bVar3;
          bVar3 = *pbVar19;
          uVar15 = (uVar15 + (byte)sqlite3UpperToLower[uVar17]) * -0x61c8864f;
        } while (bVar3 != 0);
      }
      uVar13 = *puVar1;
      uVar5 = 0;
      if (uVar13 != 0) {
        uVar5 = uVar15 / uVar13;
      }
      puVar1 = (uint *)(*(long *)(lVar21 + 0x228) + (ulong)(uVar15 - uVar5 * uVar13) * 0x10);
      uVar15 = *puVar1;
    }
    if (uVar15 != 0) {
      puVar12 = (undefined1 *)(puVar1 + 2);
LAB_0109da28:
      puVar12 = *(undefined1 **)puVar12;
      uVar15 = uVar15 - 1;
      pbVar19 = *(byte **)((long)puVar12 + 0x18);
      pbVar16 = pbVar10;
      do {
        bVar3 = *pbVar19;
        if (bVar3 == *pbVar16) {
          if (bVar3 == 0) goto LAB_0109d9b4;
        }
        else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar16]) goto LAB_0109da6c;
        pbVar19 = pbVar19 + 1;
        pbVar16 = pbVar16 + 1;
      } while( true );
    }
    puVar12 = findElementWithHash_nullElement;
    goto LAB_0109d9b4;
  }
  plVar24 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar24 = (long *)param_1[0x14];
  }
  *(undefined1 *)((long)plVar24 + 0x21) = 1;
  if (param_2 != (int *)0x0) {
    *(int *)(param_1 + 0x1e) = param_2[2] + (*param_2 - (int)param_1[0x1d]);
  }
  puVar26 = (undefined8 *)sqlite3MPrintf(lVar21,"CREATE VIRTUAL TABLE %T",param_1 + 0x1d);
  if (puVar20[0xc] == 0) {
    uVar17 = 0xffff8000;
  }
  else {
    uVar17 = 0xffffffff;
    plVar24 = (long *)(*(long *)(lVar21 + 0x20) + 0x18);
    do {
      lVar22 = *plVar24;
      uVar17 = (ulong)((int)uVar17 + 1);
      plVar24 = plVar24 + 4;
    } while (lVar22 != puVar20[0xc]);
  }
  iVar7 = (int)uVar17;
  sqlite3NestedParse(param_1,
                     "UPDATE %Q.sqlite_master SET type=\'table\', name=%Q, tbl_name=%Q, rootpage=0, sql=%Q WHERE rowid=#%d"
                     ,*(undefined8 *)
                       (*(long *)(lVar21 + 0x20) +
                       (-(uVar17 >> 0x1f) & 0xffffffe000000000 | uVar17 << 5)),*puVar20,*puVar20,
                     puVar26,(int)param_1[0xf]);
  plVar25 = (long *)param_1[2];
  plVar24 = plVar25;
  if (plVar25 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar24 = (long *)sqlite3VdbeCreate(param_1);
    plVar25 = (long *)param_1[2];
  }
  iVar6 = (int)plVar25[0x13];
  iVar8 = **(int **)(*(long *)(*param_1 + 0x20) + (long)iVar7 * 0x20 + 0x18);
  if (iVar6 < *(int *)((long)plVar25 + 0x9c)) {
    puVar14 = (undefined4 *)(plVar25[0x12] + (long)iVar6 * 0x18);
    *(int *)(plVar25 + 0x13) = iVar6 + 1;
    *puVar14 = 0x62;
    puVar14[1] = iVar7;
    puVar14[2] = 1;
    puVar14[3] = iVar8 + 1;
    *(undefined8 *)(puVar14 + 4) = 0;
  }
  else {
    growOp3(plVar25,0x62,uVar17,1);
  }
  iVar6 = (int)plVar24[0x13];
  if (iVar6 < *(int *)((long)plVar24 + 0x9c)) {
    puVar12 = (undefined1 *)(plVar24[0x12] + (long)iVar6 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar6 + 1;
    *puVar12 = 0xa4;
    *(undefined8 *)(puVar12 + 9) = 0;
    *(undefined8 *)(puVar12 + 1) = 0;
    *(undefined8 *)(puVar12 + 0x10) = 0;
  }
  else {
    growOp3(plVar24,0xa4,0,0,0);
  }
  uVar9 = sqlite3MPrintf(lVar21,"name=%Q AND sql=%Q",*puVar20,puVar26);
  sqlite3VdbeAddParseSchemaOp(plVar24,uVar17,uVar9,0);
  if (puVar26 == (undefined8 *)0x0) goto LAB_0109ddb0;
  if (*(long *)(lVar21 + 0x2f8) != 0) {
    measureAllocationSize(lVar21,puVar26);
    goto LAB_0109ddb0;
  }
  if (puVar26 < *(undefined8 **)(lVar21 + 0x1e8)) {
    if (puVar26 < *(undefined8 **)(lVar21 + 0x1d8)) {
      if (puVar26 < *(undefined8 **)(lVar21 + 0x1e0)) goto LAB_0109dc08;
      uVar9 = *(undefined8 *)(lVar21 + 0x1c0);
      *(undefined8 **)(lVar21 + 0x1c0) = puVar26;
    }
    else {
      uVar9 = *(undefined8 *)(lVar21 + 0x1d0);
      *(undefined8 **)(lVar21 + 0x1d0) = puVar26;
    }
    *puVar26 = uVar9;
  }
  else {
LAB_0109dc08:
    if (sqlite3Config != 0) {
      iVar6 = (*DAT_01118580)(puVar26);
      sqlite3Stat = sqlite3Stat - iVar6;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar26);
  }
LAB_0109ddb0:
  iVar8 = (int)plVar24[0x13];
  iVar2 = *(int *)((long)plVar24 + 0x9c);
  uVar9 = *puVar20;
  iVar6 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar6;
  if (iVar8 < iVar2) {
    puVar20 = (undefined8 *)(plVar24[0x12] + (long)iVar8 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar8 + 1;
    *puVar20 = 0x74;
    *(int *)(puVar20 + 1) = iVar6;
    *(undefined4 *)((long)puVar20 + 0xc) = 0;
    puVar20[2] = 0;
  }
  else {
    iVar8 = growOp3(plVar24,0x74,0,iVar6,0);
  }
  if (*(char *)(*plVar24 + 99) == '\0') {
    if (iVar8 < 0) {
      iVar8 = (int)plVar24[0x13] + -1;
    }
    vdbeChangeP4Full(plVar24,plVar24[0x12] + (long)iVar8 * 0x18,uVar9,0);
  }
  iVar8 = (int)plVar24[0x13];
  if (iVar8 < *(int *)((long)plVar24 + 0x9c)) {
    puVar14 = (undefined4 *)(plVar24[0x12] + (long)iVar8 * 0x18);
    *(int *)(plVar24 + 0x13) = iVar8 + 1;
    *puVar14 = 0xa9;
    puVar14[1] = iVar7;
    puVar14[2] = iVar6;
    puVar14[3] = 0;
    *(undefined8 *)(puVar14 + 4) = 0;
    return;
  }
  growOp3(plVar24,0xa9,uVar17,iVar6,0);
  return;
LAB_0109da6c:
  if (uVar15 == 0) goto code_r0x0109da70;
  goto LAB_0109da28;
code_r0x0109da70:
  puVar12 = findElementWithHash_nullElement;
LAB_0109d9b4:
  plVar24 = *(long **)((long)puVar12 + 0x10);
  lVar22 = puVar20[0xc];
  s = (c_char *)*puVar20;
  if ((((plVar24 != (long *)0x0) && (piVar11 = (int *)*plVar24, piVar11 != (int *)0x0)) &&
      (2 < *piVar11)) && (*(long *)(piVar11 + 0x2e) != 0)) {
    if (s == (c_char *)0x0) {
      uVar15 = 0;
    }
    else {
      uVar23 = strlen(s);
      uVar15 = (uint)uVar23 & 0x3fffffff;
    }
    plVar25 = *(long **)(lVar22 + 0x10);
    if (plVar25 != (long *)0x0) {
      do {
        puVar26 = (undefined8 *)plVar25[2];
        if ((*(char *)((long)puVar26 + 0x3f) == '\0') &&
           ((*(byte *)((long)puVar26 + 0x31) >> 4 & 1) == 0)) {
          pbVar19 = (byte *)*puVar26;
          pbVar10 = (byte *)*puVar20;
          if (pbVar19 == (byte *)0x0) {
            if (pbVar10 == (byte *)0x0) goto LAB_0109dcf4;
          }
          else if (pbVar10 != (byte *)0x0) {
            if (uVar15 != 0) {
              uVar13 = uVar15 + 1;
              pbVar16 = pbVar19;
              do {
                if ((ulong)*pbVar16 == 0) {
                  cVar18 = '\0';
                  cVar4 = sqlite3UpperToLower[*pbVar10];
LAB_0109dcec:
                  if (cVar18 != cVar4) goto LAB_0109dc7c;
                  break;
                }
                cVar18 = sqlite3UpperToLower[*pbVar16];
                cVar4 = sqlite3UpperToLower[*pbVar10];
                if (cVar18 != cVar4) goto LAB_0109dcec;
                uVar13 = uVar13 - 1;
                pbVar10 = pbVar10 + 1;
                pbVar16 = pbVar16 + 1;
              } while (1 < uVar13);
            }
LAB_0109dcf4:
            if ((pbVar19[uVar15] == 0x5f) &&
               (iVar7 = (**(code **)(*plVar24 + 0xb8))(pbVar19 + uVar15 + 1,s), iVar7 != 0)) {
              *(uint *)(puVar26 + 6) = *(uint *)(puVar26 + 6) | 0x1000;
            }
          }
        }
LAB_0109dc7c:
        plVar25 = (long *)*plVar25;
      } while (plVar25 != (long *)0x0);
    }
  }
  lVar22 = sqlite3HashInsert(lVar22 + 8,s,puVar20);
  if (lVar22 == 0) {
    param_1[0x27] = 0;
    return;
  }
  if (*(char *)(lVar21 + 99) != '\0') {
    return;
  }
  if (*(char *)(lVar21 + 100) != '\0') {
    return;
  }
  *(undefined1 *)(lVar21 + 99) = 1;
  if (0 < *(int *)(lVar21 + 0xdc)) {
    *(undefined4 *)(lVar21 + 400) = 1;
  }
  *(undefined2 *)(lVar21 + 0x19c) = 0;
  *(int *)(lVar21 + 0x198) = *(int *)(lVar21 + 0x198) + 1;
  if (*(long *)(lVar21 + 0x158) == 0) {
    return;
  }
  *(undefined4 *)(*(long *)(lVar21 + 0x158) + 0x18) = 7;
  return;
}

