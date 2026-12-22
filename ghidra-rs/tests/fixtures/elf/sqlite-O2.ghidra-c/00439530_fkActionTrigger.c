
long fkActionTrigger(long *param_1,long param_2,long *param_3,long param_4)

{
  char cVar1;
  short sVar2;
  ushort uVar3;
  long lVar4;
  char *pcVar5;
  long lVar6;
  int *piVar7;
  long lVar8;
  undefined1 uVar9;
  byte bVar10;
  int iVar11;
  ulong uVar12;
  size_t sVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined1 *puVar16;
  long lVar17;
  undefined2 uVar18;
  long lVar19;
  long lVar20;
  long in_FS_OFFSET;
  long local_118;
  long local_110;
  int *local_e0;
  long local_d8;
  uint local_c4;
  uint local_9c;
  long local_98;
  long local_90;
  undefined1 *local_88;
  undefined8 local_80;
  undefined1 *local_78;
  undefined8 local_70;
  char *local_68;
  uint local_60;
  char *local_58;
  uint local_50;
  long local_40;
  
  uVar12 = (ulong)(param_4 != 0);
  cVar1 = *(char *)((long)param_3 + uVar12 + 0x2d);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar4 = *param_1;
  if ((cVar1 == '\a') && ((*(byte *)(lVar4 + 0x32) & 8) != 0)) goto LAB_00439c6b;
  lVar17 = param_3[uVar12 + 6];
  if ((cVar1 == '\0') || (lVar17 != 0)) goto LAB_004395a1;
  local_98 = 0;
  local_90 = 0;
  iVar11 = sqlite3FkLocateIndex_constprop_0(param_1,param_2,param_3,&local_98,&local_90);
  lVar8 = local_90;
  lVar17 = local_98;
  if (iVar11 == 0) {
    if ((int)param_3[5] < 1) {
      local_d8 = 0;
      local_e0 = (int *)0x0;
      local_118 = 0;
    }
    else {
      local_d8 = 0;
      local_e0 = (int *)0x0;
      local_118 = 0;
      lVar20 = 0;
      do {
        local_80 = 3;
        local_88 = &DAT_004b759c;
        local_78 = &DAT_004b75a0;
        local_70 = 3;
        if (lVar8 == 0) {
          iVar11 = (int)param_3[8];
        }
        else {
          iVar11 = *(int *)(lVar8 + lVar20 * 4);
        }
        if (lVar17 == 0) {
          sVar2 = *(short *)(param_2 + 0x34);
        }
        else {
          sVar2 = *(short *)(*(long *)(lVar17 + 8) + lVar20 * 2);
        }
        local_58 = *(char **)(*(long *)(param_2 + 8) + (long)sVar2 * 0x10);
        if (local_58 == (char *)0x0) {
          local_50 = 0;
        }
        else {
          sVar13 = strlen(local_58);
          local_50 = (uint)sVar13 & 0x3fffffff;
        }
        pcVar5 = *(char **)(*(long *)(*param_3 + 8) + (long)iVar11 * 0x10);
        local_68 = pcVar5;
        if (pcVar5 == (char *)0x0) {
          local_c4 = 0;
        }
        else {
          sVar13 = strlen(pcVar5);
          local_c4 = (uint)sVar13 & 0x3fffffff;
        }
        local_60 = local_c4;
        sqlite3ExprAlloc(lVar4,0x3b,&local_68,0);
        uVar14 = sqlite3ExprAlloc(lVar4,0x3b,&local_58,0);
        uVar15 = sqlite3ExprAlloc(lVar4,0x3b,&local_88,0);
        uVar14 = sqlite3PExpr(param_1,0x8c,uVar15,uVar14);
        uVar14 = sqlite3PExpr(param_1,0x35,uVar14);
        local_118 = sqlite3ExprAnd(param_1,local_118,uVar14);
        if (param_4 == 0) {
          if ((cVar1 != '\a') && (cVar1 != '\n')) {
LAB_004398cd:
            if (cVar1 == '\t') {
              lVar6 = *param_3;
              lVar19 = (long)iVar11 * 0x10 + *(long *)(lVar6 + 8);
              if (((((*(byte *)(lVar19 + 0xe) & 0x60) == 0) &&
                   (uVar3 = *(ushort *)(lVar19 + 0xc), uVar3 != 0)) &&
                  (*(char *)(lVar6 + 0x3f) == '\0')) &&
                 (((piVar7 = *(int **)(lVar6 + 0x50), piVar7 != (int *)0x0 &&
                   ((int)(uint)uVar3 <= *piVar7)) &&
                  (*(long *)(piVar7 + (long)(int)(uVar3 - 1) * 6 + 2) != 0)))) {
                puVar16 = (undefined1 *)
                          exprDup(lVar4,*(long *)(piVar7 + (long)(int)(uVar3 - 1) * 6 + 2),0);
                goto LAB_0043996c;
              }
            }
            puVar16 = (undefined1 *)sqlite3DbMallocRawNN(lVar4,0x48);
            if (puVar16 != (undefined1 *)0x0) {
              *puVar16 = 0x78;
              *(undefined1 (*) [16])(puVar16 + 0x31) = (undefined1  [16])0x0;
              *(undefined1 (*) [16])(puVar16 + 0x21) = (undefined1  [16])0x0;
              *(undefined8 *)(puVar16 + 0x40) = 0;
              *(undefined2 *)(puVar16 + 0x32) = 0xffff;
              *(undefined4 *)(puVar16 + 0x28) = 1;
              *(undefined1 (*) [16])(puVar16 + 1) = (undefined1  [16])0x0;
              *(undefined1 (*) [16])(puVar16 + 0x11) = (undefined1  [16])0x0;
            }
            goto LAB_0043996c;
          }
        }
        else {
          uVar14 = sqlite3ExprAlloc(lVar4,0x3b,&local_58,0);
          uVar15 = sqlite3ExprAlloc(lVar4,0x3b,&local_78,0);
          sqlite3PExpr(param_1,0x8c,uVar15,uVar14);
          uVar14 = sqlite3ExprAlloc(lVar4,0x3b,&local_58,0);
          uVar15 = sqlite3ExprAlloc(lVar4,0x3b,&local_88,0);
          uVar14 = sqlite3PExpr(param_1,0x8c,uVar15,uVar14);
          uVar14 = sqlite3PExpr(param_1,0x2d,uVar14);
          local_d8 = sqlite3ExprAnd(param_1,local_d8,uVar14);
          if (cVar1 != '\a') {
            if (cVar1 != '\n') goto LAB_004398cd;
            sqlite3ExprAlloc(lVar4,0x3b,&local_58,0);
            uVar14 = sqlite3ExprAlloc(lVar4,0x3b,&local_78,0);
            puVar16 = (undefined1 *)sqlite3PExpr(param_1,0x8c,uVar14);
LAB_0043996c:
            local_e0 = (int *)sqlite3ExprListAppend(param_1,local_e0,puVar16);
            if (local_e0 != (int *)0x0) {
              iVar11 = *local_e0;
              uVar14 = sqlite3DbStrNDup(*param_1,pcVar5,local_c4);
              *(undefined8 *)(local_e0 + (long)(iVar11 + -1) * 6 + 4) = uVar14;
            }
          }
        }
        lVar20 = lVar20 + 1;
      } while ((int)lVar20 < (int)param_3[5]);
    }
    if (lVar8 != 0) {
      sqlite3DbFreeNN(lVar4,lVar8);
    }
    pcVar5 = *(char **)*param_3;
    if (pcVar5 == (char *)0x0) {
      iVar11 = 0xa9;
      local_9c = 0;
    }
    else {
      sVar13 = strlen(pcVar5);
      local_9c = (uint)sVar13 & 0x3fffffff;
      iVar11 = local_9c + 0xa9;
    }
    if (cVar1 == '\a') {
      local_50 = 0x1d;
      local_60 = local_9c;
      local_58 = "FOREIGN KEY constraint failed";
      local_68 = pcVar5;
      lVar17 = sqlite3ExprAlloc(lVar4,0x47,&local_58,0);
      if (lVar17 != 0) {
        *(undefined1 *)(lVar17 + 1) = 2;
      }
      uVar14 = sqlite3SrcListAppend(param_1,0,&local_68,0);
      uVar15 = sqlite3ExprListAppendNew(*param_1,lVar17);
      local_110 = sqlite3SelectNew(param_1,uVar15,uVar14,local_118,0,0,0,0,0);
      *(int *)(lVar4 + 0x198) = *(int *)(lVar4 + 0x198) + 1;
      *(undefined2 *)(lVar4 + 0x19c) = 0;
      lVar17 = sqlite3DbMallocZero(lVar4,iVar11);
      if (lVar17 != 0) {
        puVar16 = (undefined1 *)(lVar17 + 0x48);
        *(undefined1 **)(lVar17 + 0x38) = puVar16;
        *(void **)(lVar17 + 0x60) = (void *)(lVar17 + 0xa8);
        memcpy((void *)(lVar17 + 0xa8),pcVar5,(long)(int)local_9c);
        local_118 = 0;
        uVar14 = 0;
        goto LAB_00439aae;
      }
      piVar7 = (int *)(lVar4 + 0x198);
      *piVar7 = *piVar7 + -1;
      if (*piVar7 == 0) {
        puVar16 = (undefined1 *)0x0;
        *(undefined2 *)(lVar4 + 0x19c) = *(undefined2 *)(lVar4 + 0x19e);
      }
      else {
        puVar16 = (undefined1 *)0x0;
        *(undefined2 *)(lVar4 + 0x19c) = 0;
      }
    }
    else {
      *(int *)(lVar4 + 0x198) = *(int *)(lVar4 + 0x198) + 1;
      *(undefined2 *)(lVar4 + 0x19c) = 0;
      lVar17 = sqlite3DbMallocZero(lVar4,iVar11);
      if (lVar17 == 0) {
        local_110 = 0;
        lVar17 = 0;
        puVar16 = (undefined1 *)0x0;
      }
      else {
        puVar16 = (undefined1 *)(lVar17 + 0x48);
        *(undefined1 **)(lVar17 + 0x38) = puVar16;
        *(void **)(lVar17 + 0x60) = (void *)(lVar17 + 0xa8);
        memcpy((void *)(lVar17 + 0xa8),pcVar5,(long)(int)local_9c);
        if (local_118 == 0) {
          local_110 = 0;
          uVar14 = 0;
        }
        else {
          uVar14 = exprDup(lVar4,local_118,1,0);
          local_110 = 0;
        }
LAB_00439aae:
        *(undefined8 *)(lVar17 + 0x70) = uVar14;
        uVar14 = sqlite3ExprListDup(lVar4,local_e0,1);
        *(undefined8 *)(lVar17 + 0x78) = uVar14;
        uVar14 = sqlite3SelectDup(lVar4,local_110,1);
        *(undefined8 *)(lVar17 + 0x58) = uVar14;
        if (local_d8 != 0) {
          local_d8 = sqlite3PExpr(param_1,0x13,local_d8,0);
          uVar14 = 0;
          if (local_d8 != 0) {
            uVar14 = exprDup(lVar4,local_d8,1,0);
          }
          *(undefined8 *)(lVar17 + 0x18) = uVar14;
        }
      }
      piVar7 = (int *)(lVar4 + 0x198);
      *piVar7 = *piVar7 + -1;
      uVar18 = 0;
      if (*piVar7 == 0) {
        uVar18 = *(undefined2 *)(lVar4 + 0x19e);
      }
      *(undefined2 *)(lVar4 + 0x19c) = uVar18;
      if (local_118 != 0) {
        sqlite3ExprDeleteNN(lVar4,local_118);
      }
    }
    if (local_d8 != 0) {
      sqlite3ExprDeleteNN(lVar4,local_d8);
    }
    if (local_e0 != (int *)0x0) {
      exprListDeleteNN(lVar4,local_e0);
    }
    if (local_110 != 0) {
      clearSelect(lVar4,local_110,1);
    }
    if (*(char *)(lVar4 + 99) != '\x01') {
      uVar14 = *(undefined8 *)(param_2 + 0x60);
      if (cVar1 == '\a') {
        uVar9 = 0x89;
LAB_00439ce5:
        *puVar16 = uVar9;
        *(long *)(puVar16 + 8) = lVar17;
        *(undefined8 *)(lVar17 + 0x28) = uVar14;
        *(undefined8 *)(lVar17 + 0x30) = uVar14;
        param_3[uVar12 + 6] = lVar17;
        bVar10 = -(param_4 != 0) ^ 0x7f;
      }
      else {
        if (cVar1 != '\n') {
          uVar9 = 0x80;
          goto LAB_00439ce5;
        }
        if (param_4 == 0) {
          *puVar16 = 0x7f;
          bVar10 = 0x7f;
          *(long *)(puVar16 + 8) = lVar17;
          *(undefined8 *)(lVar17 + 0x28) = uVar14;
          *(undefined8 *)(lVar17 + 0x30) = uVar14;
          param_3[6] = lVar17;
        }
        else {
          *puVar16 = 0x80;
          bVar10 = 0x80;
          *(long *)(puVar16 + 8) = lVar17;
          *(undefined8 *)(lVar17 + 0x28) = uVar14;
          *(undefined8 *)(lVar17 + 0x30) = uVar14;
          param_3[7] = lVar17;
        }
      }
      *(byte *)(lVar17 + 0x10) = bVar10;
      goto LAB_004395a1;
    }
    fkTriggerDelete(lVar4,lVar17);
  }
LAB_00439c6b:
  lVar17 = 0;
LAB_004395a1:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return lVar17;
}

