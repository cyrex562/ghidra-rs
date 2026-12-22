
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void sqlite3StartTable(long *param_1,long *param_2,long param_3,int param_4,int param_5,int param_6,
                      int param_7)

{
  int iVar1;
  int iVar2;
  undefined8 uVar3;
  code *pcVar4;
  long lVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  int iVar9;
  int iVar10;
  long lVar11;
  long lVar12;
  long *plVar13;
  long lVar14;
  long lVar15;
  long *plVar16;
  char *pcVar17;
  undefined1 *puVar18;
  long in_FS_OFFSET;
  long *local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar15 = *param_1;
  if ((*(char *)(lVar15 + 0xc5) == '\0') || (*(int *)(lVar15 + 0xc0) != 1)) {
    uVar6 = sqlite3TwoPartName(param_1,param_2,param_3,&local_48);
    plVar13 = local_48;
    lVar11 = _DAT_00000008;
    if (uVar6 == 0xffffffff) goto LAB_00491bff;
    if (param_4 != 0) {
      if ((*(int *)(param_3 + 8) != 0) && (uVar6 != 1)) {
        sqlite3ErrorMsg(param_1,"temporary table name must be unqualified");
        goto LAB_00491bff;
      }
      uVar6 = 1;
    }
    if (local_48 == (long *)0x0) {
      if ((*(byte *)((long)param_1 + 0x10c) < 2) || (*(byte *)((long)param_1 + 0x10c) == 3)) {
        param_1[0x1d] = _DAT_00000000;
        param_1[0x1e] = lVar11;
                    /* WARNING: Does not return */
        pcVar4 = (code *)invalidInstructionException();
        (*pcVar4)();
      }
      lVar11 = 0;
      plVar16 = (long *)sqlite3DbMallocZero(*param_1,0x20);
      if (plVar16 == (long *)0x0) {
        lVar15 = local_48[1];
        param_1[0x1d] = *local_48;
        param_1[0x1e] = lVar15;
        goto LAB_00491bff;
      }
    }
    else {
      lVar11 = sqlite3DbStrNDup(lVar15,*local_48,(int)local_48[1]);
      sqlite3Dequote(lVar11);
      if (((*(byte *)((long)param_1 + 0x10c) < 2) || (*(byte *)((long)param_1 + 0x10c) == 3)) ||
         (plVar16 = (long *)sqlite3DbMallocZero(*param_1,0x20), plVar16 == (long *)0x0))
      goto LAB_00491b1e;
    }
    lVar14 = *plVar13;
    lVar5 = plVar13[1];
    lVar12 = param_1[0x31];
    *plVar16 = lVar11;
    plVar16[3] = lVar12;
    plVar16[1] = lVar14;
    plVar16[2] = lVar5;
    param_1[0x31] = (long)plVar16;
  }
  else {
    uVar6 = (uint)*(byte *)(lVar15 + 0xc4);
    pcVar17 = "sqlite_master";
    if (*(byte *)(lVar15 + 0xc4) == 1) {
      pcVar17 = "sqlite_temp_master";
    }
    lVar11 = sqlite3DbStrDup(lVar15,pcVar17);
    local_48 = param_2;
  }
LAB_00491b1e:
  plVar13 = local_48;
  lVar12 = local_48[1];
  param_1[0x1d] = *local_48;
  param_1[0x1e] = lVar12;
  if (lVar11 == 0) goto LAB_00491bff;
  pcVar17 = "table";
  if (param_5 != 0) {
    pcVar17 = "view";
  }
  iVar7 = sqlite3CheckObjectName(param_1,lVar11,pcVar17,lVar11);
  if (iVar7 == 0) {
    lVar12 = (long)(int)uVar6 * 0x20;
    uVar3 = *(undefined8 *)(*(long *)(lVar15 + 0x20) + lVar12);
    if (*(char *)(lVar15 + 0xc4) == '\x01') {
      param_4 = 1;
LAB_00492066:
      pcVar17 = "sqlite_temp_master";
    }
    else {
      if (param_4 == 1) goto LAB_00492066;
      pcVar17 = "sqlite_master";
    }
    iVar7 = sqlite3AuthCheck(param_1,0x12,pcVar17,0);
    if ((iVar7 == 0) &&
       ((param_6 != 0 ||
        (iVar7 = sqlite3AuthCheck(param_1,*(undefined1 *)
                                           ((long)&aCode_61 + (long)(param_4 + param_5 * 2)),lVar11,
                                  0,uVar3), iVar7 == 0)))) {
      if (*(char *)((long)param_1 + 0x10c) == '\0') {
        uVar3 = *(undefined8 *)(*(long *)(lVar15 + 0x20) + lVar12);
        iVar7 = sqlite3ReadSchema(param_1);
        if (iVar7 == 0) {
          lVar14 = sqlite3FindTable(lVar15,lVar11,uVar3);
          if (lVar14 == 0) {
            lVar14 = sqlite3FindIndex(lVar15,lVar11,uVar3);
            if (lVar14 == 0) goto LAB_00491c35;
            sqlite3ErrorMsg(param_1,"there is already an index named %s",lVar11);
          }
          else if (param_7 == 0) {
            sqlite3ErrorMsg(param_1,"table %T already exists",plVar13);
          }
          else {
            plVar13 = (long *)param_1[0x14];
            if ((long *)param_1[0x14] == (long *)0x0) {
              plVar13 = param_1;
            }
            uVar8 = 1 << ((byte)uVar6 & 0x1f);
            if (((*(uint *)((long)plVar13 + 0x74) & uVar8) == 0) &&
               (*(uint *)((long)plVar13 + 0x74) = *(uint *)((long)plVar13 + 0x74) | uVar8,
               uVar6 == 1)) {
              sqlite3OpenTempDatabase();
            }
            sqlite3ForceNotReadOnly(param_1);
          }
        }
      }
      else {
LAB_00491c35:
        plVar13 = (long *)sqlite3DbMallocZero(lVar15,0x68);
        if (plVar13 != (long *)0x0) {
          lVar14 = *(long *)(lVar15 + 0x20);
          *plVar13 = lVar11;
          *(undefined2 *)((long)plVar13 + 0x34) = 0xffff;
          lVar11 = *(long *)(lVar14 + 0x18 + lVar12);
          *(undefined4 *)((long)plVar13 + 0x2c) = 1;
          *(undefined2 *)((long)plVar13 + 0x3a) = 200;
          plVar13[0xc] = lVar11;
          param_1[0x27] = (long)plVar13;
          if (*(char *)(lVar15 + 0xc5) == '\0') {
            plVar13 = (long *)param_1[2];
            if (plVar13 == (long *)0x0) {
              if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
                *(undefined1 *)((long)param_1 + 0x23) = 1;
              }
              plVar13 = (long *)sqlite3VdbeCreate(param_1);
              if (plVar13 == (long *)0x0) goto LAB_00491bff;
            }
            sqlite3BeginWriteOperation(param_1,1,uVar6);
            if (param_6 != 0) {
              sqlite3VdbeAddOp0_isra_0(plVar13,0xa8);
            }
            iVar2 = (int)param_1[7];
            iVar7 = iVar2 + 1;
            iVar1 = iVar2 + 2;
            iVar2 = iVar2 + 3;
            *(int *)(param_1 + 0xf) = iVar7;
            *(int *)((long)param_1 + 0x7c) = iVar1;
            *(int *)(param_1 + 7) = iVar2;
            sqlite3VdbeAddOp3(plVar13,0x61,uVar6,iVar2,2);
            uVar8 = 1 << ((byte)uVar6 & 0x1f);
            *(uint *)(plVar13 + 0x1a) = *(uint *)(plVar13 + 0x1a) | uVar8;
            if ((uVar6 != 1) &&
               (*(char *)(*(long *)(*(long *)(*plVar13 + 0x20) + 8 + lVar12) + 0x11) != '\0')) {
              *(uint *)((long)plVar13 + 0xd4) = *(uint *)((long)plVar13 + 0xd4) | uVar8;
            }
            iVar9 = (int)plVar13[0x13];
            if (iVar9 < *(int *)((long)plVar13 + 0x9c)) {
              *(int *)(plVar13 + 0x13) = iVar9 + 1;
              lVar14 = (long)iVar9;
              lVar11 = plVar13[0x12];
              *(int *)(lVar11 + 4 + lVar14 * 0x18) = iVar2;
              *(undefined8 *)(lVar11 + 8 + lVar14 * 0x18) = 0;
              *(undefined8 *)(lVar11 + 0x10 + lVar14 * 0x18) = 0;
              *(undefined4 *)(lVar11 + lVar14 * 0x18) = 0x12;
            }
            else {
              iVar9 = growOp3(plVar13,0x12,iVar2,0,0);
            }
            sqlite3VdbeAddOp3(plVar13,0x62,uVar6,2,
                              (-((*(ulong *)(lVar15 + 0x30) & 2) == 0) & 3U) + 1);
            sqlite3VdbeAddOp3(plVar13,0x62,uVar6,5,*(undefined1 *)(lVar15 + 0x60));
            iVar10 = (int)plVar13[0x13];
            if (iVar9 < 0) {
              iVar9 = iVar10 + -1;
            }
            puVar18 = &dummy_68;
            if (*(char *)(*plVar13 + 99) == '\0') {
              puVar18 = (undefined1 *)(plVar13[0x12] + (long)iVar9 * 0x18);
            }
            *(int *)(puVar18 + 8) = iVar10;
            if (param_5 == 0 && param_6 == 0) {
              if (iVar10 < *(int *)((long)plVar13 + 0x9c)) {
                *(int *)(plVar13 + 0x13) = iVar10 + 1;
                lVar11 = (long)iVar10;
                lVar15 = plVar13[0x12];
                *(uint *)(lVar15 + 4 + lVar11 * 0x18) = uVar6;
                *(int *)(lVar15 + 8 + lVar11 * 0x18) = iVar1;
                *(undefined4 *)(lVar15 + 0xc + lVar11 * 0x18) = 1;
                *(undefined8 *)(lVar15 + 0x10 + lVar11 * 0x18) = 0;
                *(undefined4 *)(lVar15 + lVar11 * 0x18) = 0x91;
              }
              else {
                iVar10 = growOp3(plVar13,0x91,uVar6,iVar1,1);
              }
              *(int *)(param_1 + 0x16) = iVar10;
            }
            else {
              sqlite3VdbeAddOp3(plVar13,0x46,0,iVar1,0);
            }
            lVar15 = param_1[2];
            if (lVar15 == 0) {
              if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
                *(undefined1 *)((long)param_1 + 0x23) = 1;
              }
              lVar15 = sqlite3VdbeCreate(param_1);
            }
            if ((uVar6 != 1) &&
               (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + 8 + lVar12) + 0x11) != '\0')) {
              lockTable(param_1,uVar6,1,1,"sqlite_master");
            }
            sqlite3VdbeAddOp4Int(lVar15,0x65,0,1,uVar6,5);
            if (*(int *)((long)param_1 + 0x34) == 0) {
              *(undefined4 *)((long)param_1 + 0x34) = 1;
            }
            sqlite3VdbeAddOp3(plVar13,0x7d,0,iVar7,0);
            sqlite3VdbeAddOp4(plVar13,0x4b,6,iVar2,0,&nullRow_60,0xffffffffffffffff);
            sqlite3VdbeAddOp3(plVar13,0x7e,0,iVar2,iVar7);
            iVar7 = (int)plVar13[0x13];
            lVar15 = (long)iVar7;
            if (0 < iVar7) {
              *(undefined2 *)(plVar13[0x12] + ((long)iVar7 * 3 + -3) * 8 + 2) = 8;
            }
            if (iVar7 < *(int *)((long)plVar13 + 0x9c)) {
              *(int *)(plVar13 + 0x13) = iVar7 + 1;
              lVar11 = plVar13[0x12];
              *(undefined8 *)(lVar11 + lVar15 * 0x18) = 0x78;
              *(undefined8 *)(lVar11 + 8 + lVar15 * 0x18) = 0;
              *(undefined8 *)(lVar11 + 0x10 + lVar15 * 0x18) = 0;
            }
            else {
              growOp3(plVar13,0x78,0,0,0);
            }
          }
          goto LAB_00491bff;
        }
        *(int *)(param_1 + 6) = (int)param_1[6] + 1;
        *(undefined4 *)(param_1 + 3) = 7;
      }
    }
  }
  *(undefined1 *)((long)param_1 + 0x1d) = 1;
  sqlite3DbFreeNN(lVar15,lVar11);
LAB_00491bff:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

