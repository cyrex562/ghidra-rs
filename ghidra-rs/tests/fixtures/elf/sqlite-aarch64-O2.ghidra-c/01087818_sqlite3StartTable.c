
void sqlite3StartTable(long *param_1,long *param_2,long *param_3,int param_4,int param_5,int param_6
                      ,int param_7)

{
  int iVar1;
  byte bVar2;
  int iVar3;
  usize len;
  char cVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  uint uVar8;
  undefined4 uVar9;
  ____u8 dest;
  undefined8 *puVar10;
  long *plVar11;
  char *pcVar12;
  int iVar13;
  long lVar14;
  undefined8 uVar15;
  undefined1 *puVar16;
  ulong uVar17;
  byte bVar18;
  long lVar19;
  ____const_u8 src;
  ulong uVar20;
  ulong uVar21;
  
  lVar19 = *param_1;
  if (*(char *)(lVar19 + 0xc5) == '\0') {
    if ((int)param_3[1] == 0) goto LAB_01087950;
    uVar8 = sqlite3FindDb(lVar19,param_2);
    if ((int)uVar8 < 0) {
      sqlite3ErrorMsg(param_1,"unknown database %T",param_2);
      return;
    }
    param_2 = param_3;
    uVar5 = uVar8;
    if (param_4 != 0) goto LAB_010878ec;
LAB_0108795c:
    uVar20 = (ulong)uVar5;
LAB_01087960:
    if ((param_2 == (long *)0x0) || (src = (____const_u8)*param_2, src == (____const_u8)0x0)) {
      dest = (____u8)0x0;
    }
    else {
      uVar21 = (ulong)*(uint *)(param_2 + 1);
      dest = (____u8)sqlite3DbMallocRawNN(lVar19,uVar21 + 1);
      if (dest != (____u8)0x0) {
        memcpyFast(dest,src,uVar21);
        dest[uVar21] = 0;
        bVar18 = *dest;
        if ((char)sqlite3CtypeMap[bVar18] < '\0') {
          uVar21 = 0;
          bVar2 = 0x5d;
          if (bVar18 != 0x5b) {
            bVar2 = bVar18;
          }
          uVar17 = 1;
          while( true ) {
            bVar18 = dest[(int)uVar17];
            if ((dest[(int)uVar17] == bVar2) &&
               (uVar17 = (long)(int)uVar17 + 1, bVar18 = bVar2, dest[uVar17] != bVar2)) break;
            dest[uVar21] = bVar18;
            uVar21 = uVar21 + 1;
            uVar17 = (ulong)((int)uVar17 + 1);
          }
          dest[uVar21 & 0xffffffff] = 0;
        }
      }
    }
    if ((3 < *(byte *)((long)param_1 + 0x10c)) || (*(byte *)((long)param_1 + 0x10c) == 2)) {
      if (*param_1 == 0) {
        puVar10 = (undefined8 *)sqlite3Malloc(0x20);
      }
      else {
        puVar10 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x20);
      }
      if (puVar10 != (undefined8 *)0x0) {
        puVar10[2] = 0;
        puVar10[3] = 0;
        *puVar10 = dest;
        puVar10[1] = 0;
        lVar14 = *param_2;
        puVar10[2] = param_2[1];
        puVar10[1] = lVar14;
        lVar14 = param_1[0x31];
        param_1[0x31] = (long)puVar10;
        puVar10[3] = lVar14;
      }
    }
    lVar14 = *param_2;
    param_1[0x1e] = param_2[1];
    param_1[0x1d] = lVar14;
    if (dest == (____u8)0x0) {
      return;
    }
  }
  else {
    if (*(int *)(lVar19 + 0xc0) != 1) {
      if ((int)param_3[1] != 0) {
        pcVar12 = "corrupt database";
        goto LAB_0108791c;
      }
LAB_01087950:
      uVar8 = (uint)*(byte *)(lVar19 + 0xc4);
      uVar5 = (uint)*(byte *)(lVar19 + 0xc4);
      if (param_4 == 0) goto LAB_0108795c;
LAB_010878ec:
      uVar20 = 1;
      if ((uVar8 != 1) && ((int)param_3[1] != 0)) {
        pcVar12 = "temporary table name must be unqualified";
LAB_0108791c:
        sqlite3ErrorMsg(param_1,pcVar12);
        return;
      }
      goto LAB_01087960;
    }
    bVar18 = *(byte *)(lVar19 + 0xc4);
    uVar20 = (ulong)bVar18;
    len = 0x13;
    if (bVar18 != 1) {
      len = 0xe;
    }
    dest = (____u8)sqlite3DbMallocRawNN(lVar19,len);
    if (dest == (____u8)0x0) {
      lVar19 = *param_2;
      param_1[0x1e] = param_2[1];
      param_1[0x1d] = lVar19;
      return;
    }
    pcVar12 = "sqlite_temp_master";
    if (bVar18 != 1) {
      pcVar12 = "sqlite_master";
    }
    memcpyFast(dest,(____const_u8)pcVar12,len);
    lVar14 = *param_2;
    param_1[0x1e] = param_2[1];
    param_1[0x1d] = lVar14;
  }
  pcVar12 = "table";
  if (param_5 != 0) {
    pcVar12 = "view";
  }
  iVar6 = sqlite3CheckObjectName(param_1,dest,pcVar12,dest);
  if (iVar6 == 0) {
    lVar14 = *param_1;
    if (*(char *)(lVar19 + 0xc4) == '\x01') {
      param_4 = 1;
    }
    uVar15 = *(undefined8 *)(*(long *)(lVar19 + 0x20) + uVar20 * 0x20);
    pcVar12 = "sqlite_temp_master";
    if (param_4 != 1) {
      pcVar12 = "sqlite_master";
    }
    if (((*(code **)(lVar14 + 0x1f0) == (code *)0x0) || (*(char *)(lVar14 + 0xc5) != '\0')) ||
       (*(char *)((long)param_1 + 0x10c) != '\0')) {
LAB_01087ad8:
      if (param_6 == 0) {
        lVar14 = *param_1;
        if (((*(code **)(lVar14 + 0x1f0) != (code *)0x0) && (*(char *)(lVar14 + 0xc5) == '\0')) &&
           (*(char *)((long)param_1 + 0x10c) == '\0')) {
          uVar8 = (**(code **)(lVar14 + 0x1f0))
                            (*(undefined8 *)(lVar14 + 0x1f8),
                             *(undefined1 *)
                              ((long)&sqlite3StartTable_aCode + (long)(param_4 + param_5 * 2)),dest,
                             0,uVar15,param_1[0x2a]);
          if (uVar8 == 1) goto LAB_01087df8;
          if ((uVar8 & 0xfffffffd) != 0) goto LAB_01087e40;
          if (uVar8 != 0) goto LAB_01087e58;
        }
      }
      if (*(char *)((long)param_1 + 0x10c) == '\0') {
        lVar14 = *param_1;
        uVar15 = *(undefined8 *)(*(long *)(lVar19 + 0x20) + uVar20 * 0x20);
        if (*(char *)(lVar14 + 0xc5) != '\0') {
LAB_01087d1c:
          lVar14 = sqlite3FindTable(lVar19,dest,uVar15);
          if (lVar14 == 0) {
            lVar14 = sqlite3FindIndex(lVar19,dest,uVar15);
            if (lVar14 == 0) goto LAB_01087aec;
            sqlite3ErrorMsg(param_1,"there is already an index named %s",dest);
          }
          else if (param_7 == 0) {
            sqlite3ErrorMsg(param_1,"table %T already exists",param_2);
          }
          else {
            sqlite3CodeVerifySchema(param_1,uVar20);
            sqlite3ForceNotReadOnly(param_1);
          }
          goto LAB_01087e58;
        }
        iVar6 = sqlite3Init(lVar14,param_1 + 1);
        if (iVar6 == 0) {
          if (*(char *)(lVar14 + 0x6b) != '\0') {
            *(uint *)(lVar14 + 0x2c) = *(uint *)(lVar14 + 0x2c) | 0x10;
          }
          goto LAB_01087d1c;
        }
        iVar13 = (int)param_1[6];
        *(int *)(param_1 + 3) = iVar6;
      }
      else {
LAB_01087aec:
        puVar10 = (undefined8 *)sqlite3DbMallocRawNN(lVar19,0x68);
        if (puVar10 != (undefined8 *)0x0) {
          *puVar10 = dest;
          puVar10[6] = 0;
          puVar10[5] = 0;
          puVar10[0xc] = 0;
          puVar10[0xb] = 0;
          puVar10[10] = 0;
          puVar10[9] = 0;
          puVar10[8] = 0;
          puVar10[7] = 0;
          puVar10[4] = 0;
          puVar10[3] = 0;
          puVar10[2] = 0;
          puVar10[1] = 0;
          lVar14 = *(long *)(lVar19 + 0x20);
          *(undefined2 *)((long)puVar10 + 0x34) = 0xffff;
          *(undefined4 *)((long)puVar10 + 0x2c) = 1;
          *(undefined2 *)((long)puVar10 + 0x3a) = 200;
          cVar4 = *(char *)(lVar19 + 0xc5);
          param_1[0x27] = (long)puVar10;
          puVar10[0xc] = *(undefined8 *)(lVar14 + uVar20 * 0x20 + 0x18);
          if (cVar4 != '\0') {
            return;
          }
          plVar11 = (long *)sqlite3GetVdbe(param_1);
          if (plVar11 == (long *)0x0) {
            return;
          }
          sqlite3BeginWriteOperation(param_1,1,uVar20);
          if (param_6 != 0) {
            sqlite3VdbeAddOp0(plVar11,0xa8);
          }
          iVar1 = (int)param_1[7];
          iVar6 = iVar1 + 3;
          iVar13 = iVar1 + 1;
          iVar1 = iVar1 + 2;
          *(int *)(param_1 + 0xf) = iVar13;
          *(int *)((long)param_1 + 0x7c) = iVar1;
          *(int *)(param_1 + 7) = iVar6;
          sqlite3VdbeAddOp3(plVar11,0x61,uVar20,iVar6,2);
          uVar8 = 1 << (ulong)((uint)uVar20 & 0x1f);
          *(uint *)(plVar11 + 0x1a) = *(uint *)(plVar11 + 0x1a) | uVar8;
          if (((uint)uVar20 != 1) &&
             (*(char *)(*(long *)(*(long *)(*plVar11 + 0x20) + uVar20 * 0x20 + 8) + 0x11) != '\0'))
          {
            *(uint *)((long)plVar11 + 0xd4) = *(uint *)((long)plVar11 + 0xd4) | uVar8;
          }
          iVar7 = sqlite3VdbeAddOp1(plVar11,0x12,iVar6);
          uVar9 = 4;
          if ((*(ulong *)(lVar19 + 0x30) & 2) != 0) {
            uVar9 = 1;
          }
          sqlite3VdbeAddOp3(plVar11,0x62,uVar20,2,uVar9);
          sqlite3VdbeAddOp3(plVar11,0x62,uVar20,5,*(undefined1 *)(lVar19 + 0x60));
          if (*(char *)(*plVar11 + 99) == '\0') {
            iVar3 = (int)plVar11[0x13] + -1;
            if (-1 < iVar7) {
              iVar3 = iVar7;
            }
            puVar16 = (undefined1 *)(plVar11[0x12] + (long)iVar3 * 0x18);
          }
          else {
            puVar16 = &sqlite3VdbeGetOp_dummy;
          }
          *(int *)(puVar16 + 8) = (int)plVar11[0x13];
          if (param_6 == 0 && param_5 == 0) {
            uVar9 = sqlite3VdbeAddOp3(plVar11,0x91,uVar20,iVar1,1);
            *(undefined4 *)(param_1 + 0x16) = uVar9;
          }
          else {
            sqlite3VdbeAddOp2(plVar11,0x46,0,iVar1);
          }
          sqlite3OpenSchemaTable(param_1,uVar20);
          sqlite3VdbeAddOp2(plVar11,0x7d,0,iVar13);
          sqlite3VdbeAddOp4(plVar11,0x4b,6,iVar6,0,&sqlite3StartTable_nullRow,0xffffffff);
          sqlite3VdbeAddOp3(plVar11,0x7e,0,iVar6,iVar13);
          if (0 < (int)*(uint *)(plVar11 + 0x13)) {
            *(undefined2 *)(plVar11[0x12] + (ulong)*(uint *)(plVar11 + 0x13) * 0x18 + -0x16) = 8;
          }
          sqlite3VdbeAddOp0(plVar11,0x78);
          return;
        }
        iVar13 = (int)param_1[6];
        *(undefined4 *)(param_1 + 3) = 7;
      }
      *(int *)(param_1 + 6) = iVar13 + 1;
    }
    else {
      uVar8 = (**(code **)(lVar14 + 0x1f0))
                        (*(undefined8 *)(lVar14 + 0x1f8),0x12,pcVar12,0,uVar15,param_1[0x2a]);
      if (uVar8 == 1) {
LAB_01087df8:
        uVar9 = 0x17;
        pcVar12 = "not authorized";
      }
      else {
        if ((uVar8 & 0xfffffffd) == 0) {
          if (uVar8 == 0) goto LAB_01087ad8;
          goto LAB_01087e58;
        }
LAB_01087e40:
        uVar9 = 1;
        pcVar12 = "authorizer malfunction";
      }
      sqlite3ErrorMsg(param_1,pcVar12);
      *(undefined4 *)(param_1 + 3) = uVar9;
    }
LAB_01087e58:
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
    lVar14 = *(long *)(lVar19 + 0x2f8);
  }
  else {
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
    if (lVar19 == 0) goto LAB_01087e8c;
    lVar14 = *(long *)(lVar19 + 0x2f8);
  }
  if (lVar14 != 0) {
    measureAllocationSize(lVar19,dest);
    return;
  }
  if (*(____u8 *)(lVar19 + 0x1e8) <= dest) {
LAB_01087e8c:
    if (sqlite3Config != 0) {
      iVar6 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar6;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
                    /* WARNING: Could not recover jumptable at 0x01087ef0. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (*DAT_01118570)(dest);
    return;
  }
  if (dest < *(____u8 *)(lVar19 + 0x1d8)) {
    if (dest < *(____u8 *)(lVar19 + 0x1e0)) goto LAB_01087e8c;
    uVar15 = *(undefined8 *)(lVar19 + 0x1c0);
    *(____u8 *)(lVar19 + 0x1c0) = dest;
  }
  else {
    uVar15 = *(undefined8 *)(lVar19 + 0x1d0);
    *(____u8 *)(lVar19 + 0x1d0) = dest;
  }
  *(undefined8 *)dest = uVar15;
  return;
}

