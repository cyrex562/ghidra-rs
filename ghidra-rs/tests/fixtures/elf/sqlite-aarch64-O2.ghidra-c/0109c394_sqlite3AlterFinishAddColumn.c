
void sqlite3AlterFinishAddColumn(long *param_1,undefined8 *param_2)

{
  byte bVar1;
  long lVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  undefined8 *puVar7;
  ____u8 dest;
  char *pcVar8;
  int *piVar9;
  byte *pbVar10;
  byte *pbVar11;
  long lVar12;
  undefined8 uVar13;
  undefined4 uVar14;
  long lVar15;
  long *plVar16;
  long lVar17;
  long lVar18;
  ulong len;
  ____const_u8 src;
  long *plVar19;
  ulong uVar20;
  long local_68;
  
  if ((int)param_1[6] != 0) {
    return;
  }
  lVar15 = *param_1;
  if (*(char *)(lVar15 + 99) != '\0') {
    return;
  }
  plVar19 = (long *)param_1[0x27];
  if (plVar19[0xc] == 0) {
    uVar20 = 0xffff8000;
  }
  else {
    uVar20 = 0xffffffff;
    plVar16 = (long *)(*(long *)(lVar15 + 0x20) + 0x18);
    do {
      lVar12 = *plVar16;
      uVar20 = (ulong)((int)uVar20 + 1);
      plVar16 = plVar16 + 4;
    } while (lVar12 != plVar19[0xc]);
  }
  lVar2 = *plVar19;
  lVar12 = plVar19[1] + (long)*(short *)((long)plVar19 + 0x36) * 0x10;
  uVar3 = *(ushort *)(lVar12 + -4);
  uVar13 = *(undefined8 *)
            (*(long *)(lVar15 + 0x20) + (-(uVar20 >> 0x1f) & 0xffffffe000000000 | uVar20 << 5));
  if ((((uVar3 == 0) || (*(char *)((long)plVar19 + 0x3f) != '\0')) ||
      (piVar9 = (int *)plVar19[10], piVar9 == (int *)0x0)) || (*piVar9 < (int)(uint)uVar3)) {
    lVar17 = 0;
  }
  else {
    lVar17 = *(long *)(piVar9 + (ulong)uVar3 * 6 + -4);
  }
  puVar7 = (undefined8 *)sqlite3FindTable(lVar15,lVar2 + 0x10,uVar13);
  if (((*(code **)(lVar15 + 0x1f0) != (code *)0x0) && (*(char *)(lVar15 + 0xc5) == '\0')) &&
     (*(char *)((long)param_1 + 0x10c) == '\0')) {
    uVar5 = (**(code **)(lVar15 + 0x1f0))
                      (*(undefined8 *)(lVar15 + 0x1f8),0x1a,uVar13,*puVar7,0,param_1[0x2a]);
    if (uVar5 == 1) {
      uVar14 = 0x17;
      pcVar8 = "not authorized";
LAB_0109c7dc:
      sqlite3ErrorMsg(param_1,pcVar8);
      *(undefined4 *)(param_1 + 3) = uVar14;
      return;
    }
    if ((uVar5 & 0xfffffffd) != 0) {
      uVar14 = 1;
      pcVar8 = "authorizer malfunction";
      goto LAB_0109c7dc;
    }
    if (uVar5 != 0) {
      return;
    }
  }
  uVar3 = *(ushort *)(lVar12 + -2);
  if ((uVar3 & 1) != 0) {
    pcVar8 = "Cannot add a PRIMARY KEY column";
LAB_0109c4a0:
    sqlite3ErrorMsg(param_1,pcVar8);
    return;
  }
  if (plVar19[2] != 0) {
    pcVar8 = "Cannot add a UNIQUE column";
    goto LAB_0109c4a0;
  }
  if ((uVar3 & 0x60) == 0) {
    lVar18 = lVar17;
    if ((lVar17 != 0) && (lVar18 = 0, **(char **)(lVar17 + 0x10) != 'x')) {
      lVar18 = lVar17;
    }
    if ((((*(byte *)(lVar15 + 0x31) >> 6 & 1) == 0) || (plVar19[9] == 0)) || (lVar18 == 0)) {
      if (((*(byte *)(lVar12 + -8) & 0xf) != 0) && (lVar18 == 0)) {
        pcVar8 = "Cannot add a NOT NULL column with default value NULL";
        goto LAB_0109c584;
      }
      if (lVar18 == 0) goto LAB_0109c590;
    }
    else {
      sqlite3NestedParse(param_1,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",
                         "Cannot add a REFERENCES column with non-NULL default value",uVar13,
                         lVar2 + 0x10);
    }
    local_68 = 0;
    iVar6 = valueFromExpr(lVar15,lVar18,1,0x41,&local_68);
    lVar17 = local_68;
    if (iVar6 != 0) {
      return;
    }
    if (local_68 == 0) {
      sqlite3NestedParse(param_1,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",
                         "Cannot add a column with non-constant default",uVar13,lVar2 + 0x10);
    }
    sqlite3ValueFree(lVar17);
  }
  else {
    if ((uVar3 >> 6 & 1) == 0) goto LAB_0109c590;
    pcVar8 = "cannot add a STORED column";
LAB_0109c584:
    sqlite3NestedParse(param_1,"SELECT raise(ABORT,%Q) FROM \"%w\".\"%w\"",pcVar8,uVar13,
                       lVar2 + 0x10);
  }
LAB_0109c590:
  src = (____const_u8)*param_2;
  if (src != (____const_u8)0x0) {
    len = (ulong)*(uint *)(param_2 + 1);
    dest = (____u8)sqlite3DbMallocRawNN(lVar15,len + 1);
    if (dest != (____u8)0x0) {
      memcpyFast(dest,src,len);
      dest[len] = 0;
      if (*(int *)(param_2 + 1) - 1U != 0) {
        pbVar11 = dest + (*(int *)(param_2 + 1) - 1U);
        do {
          if (((ulong)*pbVar11 != 0x3b) && ((sqlite3CtypeMap[*pbVar11] & 1) == 0)) break;
          pbVar10 = pbVar11 + -1;
          *pbVar11 = 0;
          pbVar11 = pbVar10;
        } while (dest < pbVar10);
      }
      sqlite3NestedParse(param_1,
                         "UPDATE \"%w\".sqlite_master SET sql = printf(\'%%.%ds, \',sql) || %Q || substr(sql,1+length(printf(\'%%.%ds\',sql))) WHERE type = \'table\' AND name = %Q"
                         ,uVar13,(int)plVar19[8],dest,(int)plVar19[8],lVar2 + 0x10);
      sqlite3DbFree(lVar15,dest);
    }
  }
  plVar16 = (long *)param_1[2];
  if (plVar16 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar16 = (long *)sqlite3VdbeCreate(param_1);
    if (plVar16 == (long *)0x0) {
      return;
    }
  }
  uVar5 = (uint)uVar20;
  if (*(char *)((long)param_1 + 0x1f) == '\0') {
    iVar6 = (int)param_1[7] + 1;
    *(int *)(param_1 + 7) = iVar6;
  }
  else {
    bVar1 = *(char *)((long)param_1 + 0x1f) - 1;
    *(byte *)((long)param_1 + 0x1f) = bVar1;
    iVar6 = *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200);
  }
  sqlite3VdbeAddOp3(plVar16,0x61,uVar20,iVar6,2);
  uVar4 = 1 << (ulong)(uVar5 & 0x1f);
  *(uint *)(plVar16 + 0x1a) = *(uint *)(plVar16 + 0x1a) | uVar4;
  if ((uVar5 != 1) &&
     (*(char *)(*(long *)(*(long *)(*plVar16 + 0x20) + (long)(int)uVar5 * 0x20 + 8) + 0x11) != '\0')
     ) {
    *(uint *)((long)plVar16 + 0xd4) = *(uint *)((long)plVar16 + 0xd4) | uVar4;
  }
  sqlite3VdbeAddOp2(plVar16,0x54,iVar6,0xfffffffe);
  sqlite3VdbeAddOp2(plVar16,0x31,iVar6,(int)plVar16[0x13] + 2);
  sqlite3VdbeAddOp3(plVar16,0x62,uVar20,2,3);
  if (iVar6 != 0) {
    bVar1 = *(byte *)((long)param_1 + 0x1f);
    if (bVar1 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
      *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = iVar6;
    }
  }
  renameReloadSchema(param_1,uVar20,3);
  if ((plVar19[4] == 0) &&
     (((*(byte *)(lVar12 + -8) & 0xf) == 0 || ((*(ushort *)(lVar12 + -2) & 0x60) == 0)))) {
    return;
  }
  sqlite3NestedParse(param_1,
                     "SELECT CASE WHEN quick_check GLOB \'CHECK*\' THEN raise(ABORT,\'CHECK constraint failed\') ELSE raise(ABORT,\'NOT NULL constraint failed\') END  FROM pragma_quick_check(\"%w\",\"%w\") WHERE quick_check GLOB \'CHECK*\' OR quick_check GLOB \'NULL*\'"
                     ,lVar2 + 0x10,uVar13);
  return;
}

