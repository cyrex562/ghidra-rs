
void sqlite3FinishTrigger(long *param_1,long param_2,undefined8 *param_3)

{
  int iVar1;
  int iVar2;
  usize uVar3;
  ____u8 dest;
  int *piVar4;
  undefined8 uVar5;
  long *plVar6;
  long lVar7;
  long lVar8;
  undefined8 *puVar9;
  int iVar10;
  c_char *s;
  long lVar11;
  ulong len;
  undefined8 *puVar12;
  ____const_u8 src;
  c_char *pcStack_160;
  uint local_158;
  long *local_150;
  long *plStack_148;
  code *local_140;
  code *pcStack_138;
  code *local_130;
  undefined4 local_128;
  undefined2 local_124;
  long **local_120;
  undefined8 uStack_118;
  undefined1 local_110;
  undefined8 local_108;
  char *pcStack_100;
  c_char **local_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 uStack_e0;
  undefined8 uStack_d8;
  undefined8 local_d0;
  long lStack_c8;
  undefined8 uStack_c0;
  undefined8 uStack_b8;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 local_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  
  puVar9 = (undefined8 *)param_1[0x29];
  lVar8 = *param_1;
  param_1[0x29] = 0;
  if (((int)param_1[6] != 0) || (puVar9 == (undefined8 *)0x0)) goto LAB_01099ed4;
  if (puVar9[5] == 0) {
    iVar10 = -0x8000;
  }
  else {
    iVar10 = -1;
    plVar6 = (long *)(*(long *)(lVar8 + 0x20) + 0x18);
    do {
      lVar7 = *plVar6;
      iVar10 = iVar10 + 1;
      plVar6 = plVar6 + 4;
    } while (lVar7 != puVar9[5]);
  }
  s = (c_char *)*puVar9;
  puVar9[7] = param_2;
  if (param_2 != 0) {
    lVar7 = param_2;
    do {
      *(undefined8 **)(lVar7 + 8) = puVar9;
      lVar7 = *(long *)(lVar7 + 0x50);
    } while (lVar7 != 0);
  }
  pcStack_160 = s;
  if (s == (c_char *)0x0) {
    local_158 = 0;
  }
  else {
    uVar3 = strlen(s);
    local_158 = (uint)uVar3 & 0x3fffffff;
  }
  lVar7 = (long)iVar10;
  local_110 = iVar10 == 1;
  local_120 = &local_150;
  puVar12 = (undefined8 *)(*(long *)(lVar8 + 0x20) + lVar7 * 0x20);
  local_f8 = &pcStack_160;
  local_128 = 0;
  local_108 = *puVar12;
  uStack_118 = puVar12[3];
  local_124 = 0;
  pcStack_100 = "trigger";
  local_140 = fixExprCb;
  pcStack_138 = fixSelectCb;
  local_130 = sqlite3WalkWinDefnDummyCallback;
  local_150 = param_1;
  plStack_148 = param_1;
  if (param_2 != 0) {
    do {
      iVar1 = sqlite3WalkSelect(&plStack_148,*(undefined8 *)(param_2 + 0x10));
      if (iVar1 != 0) goto LAB_01099ed0;
      if (*(long *)(param_2 + 0x28) != 0) {
        iVar1 = walkExpr(&plStack_148);
        if (iVar1 != 0) goto LAB_01099ed0;
      }
      piVar4 = *(int **)(param_2 + 0x30);
      if ((piVar4 != (int *)0x0) && (0 < *piVar4)) {
        plVar6 = (long *)(piVar4 + 2);
        iVar1 = *piVar4 + 1;
        do {
          if ((*plVar6 != 0) && (iVar2 = walkExpr(&plStack_148), iVar2 != 0)) goto LAB_01099ed0;
          iVar1 = iVar1 + -1;
          plVar6 = plVar6 + 3;
        } while (1 < iVar1);
      }
      if (*(long *)(param_2 + 0x20) != 0) {
        uStack_e8 = 0;
        local_f0 = 0;
        uStack_d8 = 0;
        uStack_e0 = 0;
        local_d0 = 0;
        uStack_b8 = 0;
        uStack_c0 = 0;
        uStack_a8 = 0;
        local_b0 = 0;
        uStack_98 = 0;
        uStack_a0 = 0;
        uStack_88 = 0;
        local_90 = 0;
        uStack_78 = 0;
        uStack_80 = 0;
        lStack_c8 = *(long *)(param_2 + 0x20);
        iVar1 = sqlite3WalkSelect(&plStack_148,&local_f0);
        if (iVar1 != 0) goto LAB_01099ed0;
      }
      for (puVar12 = *(undefined8 **)(param_2 + 0x40); puVar12 != (undefined8 *)0x0;
          puVar12 = (undefined8 *)puVar12[4]) {
        piVar4 = (int *)*puVar12;
        if ((piVar4 != (int *)0x0) && (0 < *piVar4)) {
          plVar6 = (long *)(piVar4 + 2);
          iVar1 = *piVar4 + 1;
          do {
            if ((*plVar6 != 0) && (iVar2 = walkExpr(&plStack_148), iVar2 != 0)) goto LAB_01099ed0;
            iVar1 = iVar1 + -1;
            plVar6 = plVar6 + 3;
          } while (1 < iVar1);
        }
        if (puVar12[1] != 0) {
          iVar1 = walkExpr(&plStack_148);
          if (iVar1 != 0) goto LAB_01099ed0;
        }
        piVar4 = (int *)puVar12[2];
        if ((piVar4 != (int *)0x0) && (0 < *piVar4)) {
          plVar6 = (long *)(piVar4 + 2);
          iVar1 = *piVar4 + 1;
          do {
            if ((*plVar6 != 0) && (iVar2 = walkExpr(&plStack_148), iVar2 != 0)) goto LAB_01099ed0;
            iVar1 = iVar1 + -1;
            plVar6 = plVar6 + 3;
          } while (1 < iVar1);
        }
        if (puVar12[3] != 0) {
          iVar1 = walkExpr(&plStack_148);
          if (iVar1 != 0) goto LAB_01099ed0;
        }
      }
      param_2 = *(long *)(param_2 + 0x50);
    } while (param_2 != 0);
  }
  if (puVar9[3] == 0) {
LAB_01099d80:
    if (*(byte *)((long)param_1 + 0x10c) < 2) {
      puVar12 = puVar9;
      if (*(char *)(lVar8 + 0xc5) == '\0') {
        lVar11 = param_1[2];
        if (lVar11 == 0) {
          if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
            *(undefined1 *)((long)param_1 + 0x23) = 1;
          }
          lVar11 = sqlite3VdbeCreate(param_1);
          param_2 = 0;
          if (lVar11 == 0) goto LAB_01099ed4;
        }
        sqlite3BeginWriteOperation(param_1,0,iVar10);
        src = (____const_u8)*param_3;
        if (src == (____const_u8)0x0) {
          dest = (____u8)0x0;
        }
        else {
          len = (ulong)*(uint *)(param_3 + 1);
          dest = (____u8)sqlite3DbMallocRawNN(lVar8,len + 1);
          if (dest != (____u8)0x0) {
            memcpyFast(dest,src,len);
            dest[len] = 0;
          }
        }
        sqlite3NestedParse(param_1,
                           "INSERT INTO %Q.sqlite_master VALUES(\'trigger\',%Q,%Q,0,\'CREATE TRIGGER %q\')"
                           ,*(undefined8 *)(*(long *)(lVar8 + 0x20) + lVar7 * 0x20),s,puVar9[1],dest
                          );
        sqlite3DbFree(lVar8,dest);
        sqlite3ChangeCookie(param_1,iVar10);
        uVar5 = sqlite3MPrintf(lVar8,"type=\'trigger\' AND name=\'%q\'",s);
        sqlite3VdbeAddParseSchemaOp(lVar11,iVar10,uVar5,0);
      }
    }
    else {
      param_1[0x29] = (long)puVar9;
      puVar12 = (undefined8 *)0x0;
    }
    puVar9 = puVar12;
    if (*(char *)(lVar8 + 0xc5) != '\0') {
      puVar9 = (undefined8 *)
               sqlite3HashInsert(*(long *)(*(long *)(lVar8 + 0x20) + lVar7 * 0x20 + 0x18) + 0x38,s,
                                 puVar12);
      if (puVar9 == (undefined8 *)0x0) {
        if (puVar12[5] == puVar12[6]) {
          lVar7 = sqlite3HashFind(puVar12[6] + 8,puVar12[1]);
          uVar5 = *(undefined8 *)(lVar7 + 0x58);
          param_2 = 0;
          *(undefined8 **)(lVar7 + 0x58) = puVar12;
          puVar12[8] = uVar5;
          puVar9 = (undefined8 *)0x0;
        }
        else {
          puVar9 = (undefined8 *)0x0;
          param_2 = 0;
        }
      }
      else {
        if ((*(char *)(lVar8 + 99) == '\0') && (*(char *)(lVar8 + 100) == '\0')) {
          *(undefined1 *)(lVar8 + 99) = 1;
          if (0 < *(int *)(lVar8 + 0xdc)) {
            *(undefined4 *)(lVar8 + 400) = 1;
          }
          *(undefined2 *)(lVar8 + 0x19c) = 0;
          *(int *)(lVar8 + 0x198) = *(int *)(lVar8 + 0x198) + 1;
          if (*(long *)(lVar8 + 0x158) != 0) {
            param_2 = 0;
            *(undefined4 *)(*(long *)(lVar8 + 0x158) + 0x18) = 7;
            goto LAB_01099ed4;
          }
        }
        param_2 = 0;
      }
      goto LAB_01099ed4;
    }
  }
  else {
    iVar1 = walkExpr(&plStack_148);
    if (iVar1 == 0) goto LAB_01099d80;
  }
LAB_01099ed0:
  param_2 = 0;
LAB_01099ed4:
  sqlite3DeleteTrigger(lVar8,puVar9);
  sqlite3DeleteTriggerStep(lVar8,param_2);
  return;
}

