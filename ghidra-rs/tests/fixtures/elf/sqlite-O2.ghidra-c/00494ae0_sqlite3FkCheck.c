
void sqlite3FkCheck(long *param_1,undefined8 *param_2,int param_3,int param_4,long param_5,
                   int param_6)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  long lVar4;
  undefined8 uVar5;
  undefined8 *puVar6;
  long lVar7;
  undefined4 *puVar8;
  short sVar9;
  int iVar10;
  undefined8 *puVar11;
  ulong uVar12;
  long lVar13;
  ulong uVar14;
  long *extraout_RDX;
  long *plVar15;
  long lVar16;
  long in_FS_OFFSET;
  long *plVar17;
  ulong local_b0;
  long local_78;
  undefined4 *local_70;
  undefined4 local_54;
  long local_50;
  undefined4 *local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar4 = *param_1;
  if (((*(byte *)(lVar4 + 0x31) & 0x40) != 0) && (*(char *)((long)param_2 + 0x3f) == '\0')) {
    cVar1 = *(char *)((long)param_1 + 199);
    lVar13 = param_2[0xc];
    puVar11 = *(undefined8 **)(lVar4 + 0x20);
    if (lVar13 == 0) {
      local_78 = -0x100000;
      puVar11 = puVar11 + -0x20000;
      local_b0 = 0xffff8000;
    }
    else if (lVar13 == puVar11[3]) {
      local_78 = 0;
      local_b0 = 0;
    }
    else {
      uVar12 = 1;
      puVar6 = puVar11;
      do {
        uVar14 = uVar12;
        puVar11 = puVar6 + 4;
        plVar15 = puVar6 + 7;
        uVar12 = uVar14 + 1;
        puVar6 = puVar11;
      } while (lVar13 != *plVar15);
      local_b0 = uVar14 & 0xffffffff;
      local_78 = uVar14 << 5;
    }
    plVar15 = (long *)param_2[9];
    if (plVar15 != (long *)0x0) {
      uVar5 = *puVar11;
      do {
        local_50 = 0;
        lVar13 = plVar15[2];
        local_48 = (undefined4 *)0x0;
        if (param_5 != 0) {
          while( true ) {
            local_48 = (undefined4 *)0x0;
            local_50 = 0;
            iVar10 = sqlite3_stricmp(*param_2,lVar13);
            if (iVar10 == 0) break;
            if (0 < (int)plVar15[5]) {
              plVar17 = plVar15;
              do {
                if ((-1 < *(int *)(param_5 + (long)(int)plVar17[8] * 4)) ||
                   (((int)*(short *)((long)param_2 + 0x34) == (int)plVar17[8] && (param_6 != 0))))
                goto LAB_00494c30;
                plVar17 = plVar17 + 2;
              } while (plVar15 + (long)(int)plVar15[5] * 2 != plVar17);
            }
            plVar15 = (long *)plVar15[1];
            if (plVar15 == (long *)0x0) goto LAB_00494dbd;
            lVar13 = plVar15[2];
          }
        }
LAB_00494c30:
        if (*(char *)((long)param_1 + 199) == '\0') {
          puVar11 = (undefined8 *)sqlite3LocateTable(param_1,0,lVar13,uVar5);
          if (puVar11 != (undefined8 *)0x0) goto LAB_00494c5b;
LAB_00494eae:
          if ((cVar1 == '\0') || (*(char *)(lVar4 + 99) != '\0')) goto LAB_00494c90;
          lVar13 = param_1[2];
          if (lVar13 == 0) {
            if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
              *(undefined1 *)((long)param_1 + 0x23) = 1;
            }
            lVar13 = sqlite3VdbeCreate(param_1);
          }
          lVar7 = plVar15[5];
          if (0 < (int)lVar7) {
            iVar10 = *(int *)(lVar13 + 0x98);
            lVar16 = 0;
            do {
              sVar9 = (short)plVar15[lVar16 * 2 + 8];
              if (((*(byte *)(*plVar15 + 0x30) & 0x20) != 0) && (-1 < sVar9)) {
                sVar9 = sqlite3TableColumnToStorage_part_0(*plVar15,(int)sVar9);
              }
              lVar16 = lVar16 + 1;
              sqlite3VdbeAddOp3(lVar13,0x32,param_3 + 1 + (int)sVar9,(int)lVar7 + iVar10 + 1,0);
            } while ((int)lVar16 < (int)plVar15[5]);
          }
          sqlite3VdbeAddOp3(lVar13,0x9c,*(undefined1 *)((long)plVar15 + 0x2c),0xffffffff,0);
        }
        else {
          puVar11 = (undefined8 *)sqlite3FindTable(lVar4,lVar13,uVar5);
          if (puVar11 == (undefined8 *)0x0) goto LAB_00494eae;
LAB_00494c5b:
          uVar12 = sqlite3FkLocateIndex_constprop_0(param_1,puVar11,plVar15,&local_50);
          puVar8 = local_48;
          if ((int)uVar12 == 0) {
            local_70 = local_48;
            if (local_48 == (undefined4 *)0x0) {
              local_54 = (undefined4)plVar15[8];
              local_70 = &local_54;
            }
            if (0 < (int)plVar15[5]) {
              lVar13 = 0;
              do {
                if (local_70[lVar13] == (int)*(short *)((long)param_2 + 0x34)) {
                  local_70[lVar13] = 0xffffffff;
                }
                if (*(long *)(lVar4 + 0x1f0) != 0) {
                  if (local_50 == 0) {
                    sVar9 = *(short *)((long)puVar11 + 0x34);
                  }
                  else {
                    sVar9 = *(short *)(*(long *)(local_50 + 8) + lVar13 * 2);
                  }
                  iVar10 = sqlite3AuthReadCol(param_1,*puVar11,
                                              *(undefined8 *)(puVar11[1] + (long)sVar9 * 0x10),
                                              local_b0);
                  uVar12 = (ulong)(iVar10 == 2);
                }
                lVar13 = lVar13 + 1;
              } while ((int)lVar13 < (int)plVar15[5]);
            }
            if (((int)local_b0 != 1) &&
               (*(char *)(*(long *)(*(long *)(*param_1 + 0x20) + 8 + local_78) + 0x11) != '\0')) {
              lockTable(param_1,local_b0,*(undefined4 *)(puVar11 + 5),0);
              uVar12 = uVar12 & 0xffffffff;
            }
            *(int *)((long)param_1 + 0x34) = *(int *)((long)param_1 + 0x34) + 1;
            if (param_3 != 0) {
              fkLookupParent(param_1,local_b0,puVar11,local_50,plVar15,local_70,param_3,
                             0xffffffffffffffff,uVar12);
              uVar12 = uVar12 & 0xffffffff;
            }
            if (param_4 != 0) {
              plVar17 = (long *)param_1[0x14];
              if ((long *)param_1[0x14] == (long *)0x0) {
                plVar17 = param_1;
              }
              if (((long *)plVar17[0x2e] == (long *)0x0) ||
                 (((lVar13 = *(long *)plVar17[0x2e], lVar13 != plVar15[6] ||
                   (*(char *)((long)plVar15 + 0x2d) != '\b')) &&
                  ((lVar13 != plVar15[7] || (*(char *)((long)plVar15 + 0x2e) != '\b')))))) {
                fkLookupParent(param_1,local_b0,puVar11,local_50,plVar15,local_70,param_4,1,uVar12);
              }
            }
            if (puVar8 != (undefined4 *)0x0) {
              sqlite3DbFreeNN(lVar4);
            }
          }
          else if ((cVar1 == '\0') || (*(char *)(lVar4 + 99) != '\0')) goto LAB_00494c90;
        }
        plVar15 = (long *)plVar15[1];
      } while (plVar15 != (long *)0x0);
LAB_00494dbd:
      lVar13 = param_2[0xc];
    }
    lVar13 = findElementWithHash(lVar13 + 0x50,*param_2,0);
    plVar15 = *(long **)(lVar13 + 0x10);
    if (plVar15 != (long *)0x0) {
      do {
        local_50 = 0;
        local_48 = (undefined4 *)0x0;
        if (param_5 != 0) {
          while( true ) {
            local_48 = (undefined4 *)0x0;
            local_50 = 0;
            iVar10 = fkParentIsModified(param_2,plVar15,param_5,param_6);
            if (iVar10 != 0) break;
            plVar15 = (long *)plVar15[3];
            if (plVar15 == (long *)0x0) goto LAB_00494c90;
          }
        }
        if ((((*(char *)((long)plVar15 + 0x2c) != '\0') || ((*(byte *)(lVar4 + 0x32) & 8) != 0)) ||
            (param_1[0x14] != 0)) || ((char)param_1[4] != '\0')) {
          iVar10 = sqlite3FkLocateIndex_constprop_0(param_1,param_2,plVar15,&local_50,&local_48);
          if (iVar10 == 0) {
            lVar13 = sqlite3SrcListAppend(param_1,0,0,0);
            puVar8 = local_48;
            if (lVar13 != 0) {
              puVar11 = (undefined8 *)*plVar15;
              uVar5 = *puVar11;
              *(undefined8 **)(lVar13 + 0x28) = puVar11;
              *(undefined8 *)(lVar13 + 0x18) = uVar5;
              *(int *)((long)puVar11 + 0x2c) = *(int *)((long)puVar11 + 0x2c) + 1;
              uVar3 = *(uint *)((long)param_1 + 0x34);
              plVar17 = (long *)(ulong)uVar3;
              *(uint *)((long)param_1 + 0x34) = uVar3 + 1;
              *(uint *)(lVar13 + 0x48) = uVar3;
              if (param_4 != 0) {
                fkScanChildren(param_1,lVar13,param_2,local_50,plVar15,local_48,param_4,
                               0xffffffffffffffff);
                plVar17 = extraout_RDX;
              }
              if (param_3 != 0) {
                bVar2 = *(byte *)((long)plVar15 + (ulong)(param_5 != 0) + 0x2d);
                plVar17 = (long *)0x1;
                fkScanChildren(param_1,lVar13,param_2,local_50,plVar15,puVar8,param_3);
                if ((*(char *)((long)plVar15 + 0x2c) == '\0') && ((bVar2 & 0xfd) != 8)) {
                  plVar17 = (long *)param_1[0x14];
                  if ((long *)param_1[0x14] == (long *)0x0) {
                    plVar17 = param_1;
                  }
                  *(undefined1 *)((long)plVar17 + 0x21) = 1;
                }
              }
              *(undefined8 *)(lVar13 + 0x18) = 0;
              sqlite3SrcListDelete(lVar4,lVar13,plVar17);
            }
            if (puVar8 != (undefined4 *)0x0) {
              sqlite3DbFreeNN(lVar4,puVar8);
            }
          }
          else if ((cVar1 == '\0') || (*(char *)(lVar4 + 99) != '\0')) break;
        }
        plVar15 = (long *)plVar15[3];
      } while (plVar15 != (long *)0x0);
    }
  }
LAB_00494c90:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

