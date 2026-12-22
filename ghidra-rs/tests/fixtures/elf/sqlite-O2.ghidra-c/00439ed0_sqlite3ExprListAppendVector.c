
int * sqlite3ExprListAppendVector(long *param_1,int *param_2,long *param_3,char *param_4)

{
  byte bVar1;
  long lVar2;
  char cVar3;
  char *pcVar4;
  int iVar5;
  undefined8 *puVar6;
  long lVar7;
  int iVar8;
  long lVar9;
  long in_FS_OFFSET;
  int local_90;
  long *local_78;
  code *local_70;
  code *pcStack_68;
  undefined1 local_60 [16];
  undefined8 local_50;
  long local_40;
  
  lVar2 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_90 = 0;
  if (param_2 != (int *)0x0) {
    local_90 = *param_2;
  }
  if (param_3 == (long *)0x0) {
    if (param_4 != (char *)0x0) {
      bVar1 = *(byte *)((long)param_1 + 0x10c);
      if (bVar1 < 2) {
        sqlite3ExprDeleteNN(lVar2,param_4);
      }
      else {
        *(undefined1 *)((long)param_1 + 0x10c) = 3;
        local_50 = 0;
        local_60 = (undefined1  [16])0x0;
        local_70 = renameUnmapExprCb;
        pcStack_68 = renameUnmapSelectCb;
        local_78 = param_1;
        walkExpr(&local_78,param_4);
        *(byte *)((long)param_1 + 0x10c) = bVar1;
        sqlite3ExprDeleteNN(*param_1,param_4);
      }
    }
    goto LAB_00439fe2;
  }
  if (param_4 != (char *)0x0) {
    cVar3 = *param_4;
    iVar8 = (int)param_3[1];
    if (cVar3 == -0x77) {
LAB_0043a039:
      if (0 < iVar8) {
LAB_0043a042:
        lVar9 = 0;
        do {
          if (cVar3 == -0x77) {
            pcVar4 = (char *)sqlite3PExpr(param_1,0xb1,0,0);
            if (pcVar4 != (char *)0x0) {
              *(int *)(pcVar4 + 0x2c) = iVar8;
              *(short *)(pcVar4 + 0x30) = (short)lVar9;
              *(char **)(pcVar4 + 0x10) = param_4;
LAB_0043a068:
              param_2 = (int *)sqlite3ExprListAppend(param_1,param_2,pcVar4);
              if (param_2 != (int *)0x0) {
                puVar6 = (undefined8 *)(lVar9 * 0x10 + *param_3);
                *(undefined8 *)(param_2 + (long)(*param_2 + -1) * 6 + 4) = *puVar6;
                *puVar6 = 0;
              }
            }
LAB_0043a0a3:
            iVar8 = (int)param_3[1];
          }
          else {
            if (cVar3 != -0x50) {
              lVar7 = *param_1;
              pcVar4 = param_4;
LAB_0043a057:
              pcVar4 = (char *)exprDup(lVar7,pcVar4,0);
LAB_0043a063:
              if (pcVar4 != (char *)0x0) goto LAB_0043a068;
              goto LAB_0043a0a3;
            }
            lVar7 = *(long *)(param_4 + 0x20) + lVar9 * 0x18;
            pcVar4 = *(char **)(lVar7 + 8);
            if (1 < *(byte *)((long)param_1 + 0x10c)) {
              *(undefined8 *)(lVar7 + 8) = 0;
              goto LAB_0043a063;
            }
            if (pcVar4 != (char *)0x0) {
              lVar7 = *param_1;
              goto LAB_0043a057;
            }
          }
          lVar9 = lVar9 + 1;
          if (iVar8 <= (int)lVar9) break;
          cVar3 = *param_4;
        } while( true );
      }
      if (((*(char *)(lVar2 + 99) == '\0') && (*param_4 == -0x77)) && (param_2 != (int *)0x0)) {
        lVar9 = *(long *)(param_2 + (long)local_90 * 6 + 2);
        *(char **)(lVar9 + 0x18) = param_4;
        *(int *)(lVar9 + 0x2c) = iVar8;
        goto LAB_00439fd7;
      }
    }
    else {
      if (cVar3 == -0x51) {
        if (param_4[2] == -0x50) goto LAB_0043a1a0;
        if (param_4[2] != -0x77) goto LAB_00439f5d;
        iVar5 = **(int **)(*(long *)(param_4 + 0x20) + 0x20);
LAB_0043a030:
        if (iVar5 == iVar8) goto LAB_0043a039;
      }
      else {
        if (cVar3 == -0x50) {
LAB_0043a1a0:
          iVar5 = **(int **)(param_4 + 0x20);
          goto LAB_0043a030;
        }
LAB_00439f5d:
        if (iVar8 == 1) goto LAB_0043a042;
        iVar5 = 1;
      }
      sqlite3ErrorMsg(param_1,"%d columns assigned %d values",iVar8,iVar5);
    }
    bVar1 = *(byte *)((long)param_1 + 0x10c);
    if (1 < bVar1) {
      *(undefined1 *)((long)param_1 + 0x10c) = 3;
      local_50 = 0;
      local_60 = (undefined1  [16])0x0;
      local_70 = renameUnmapExprCb;
      pcStack_68 = renameUnmapSelectCb;
      local_78 = param_1;
      walkExpr(&local_78,param_4);
      *(byte *)((long)param_1 + 0x10c) = bVar1;
    }
    sqlite3ExprDeleteNN(*param_1,param_4);
  }
LAB_00439fd7:
  sqlite3IdListDelete_part_0(lVar2,param_3);
LAB_00439fe2:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return param_2;
}

