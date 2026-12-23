
void sqlite3CreateView(long *param_1,long *param_2,long param_3,long param_4,uint *param_5,
                      long param_6,undefined4 param_7,undefined4 param_8)

{
  undefined8 *puVar1;
  uint uVar2;
  byte bVar3;
  char cVar4;
  int iVar5;
  undefined8 uVar6;
  long lVar7;
  ulong uVar8;
  long *plVar9;
  long lVar10;
  long lVar11;
  long lVar12;
  long *local_f0;
  long *plStack_e8;
  code *local_e0;
  code *pcStack_d8;
  code *local_d0;
  undefined4 local_c8;
  undefined2 local_c4;
  undefined1 *local_c0;
  undefined8 uStack_b8;
  undefined1 local_b0;
  undefined8 local_a8;
  char *pcStack_a0;
  long local_98;
  byte *local_90;
  undefined8 uStack_88;
  long *local_80;
  code *pcStack_78;
  undefined8 local_70;
  undefined8 uStack_68;
  undefined8 uStack_60;
  undefined8 uStack_58;
  
  lVar11 = *param_1;
  if (0 < (short)param_1[0x21]) {
    sqlite3ErrorMsg(param_1,"parameters are not allowed in views");
    goto LAB_0108c9d4;
  }
  sqlite3StartTable(param_1,param_3,param_4,param_7,1,0,param_8);
  lVar12 = param_1[0x27];
  if ((lVar12 == 0) || ((int)param_1[6] != 0)) goto LAB_0108c9d4;
  iVar5 = *(int *)(param_4 + 8);
  *(uint *)(lVar12 + 0x30) = *(uint *)(lVar12 + 0x30) | 0x200;
  if (iVar5 == 0) {
LAB_0108cac0:
    param_4 = param_3;
    lVar7 = *(long *)(lVar12 + 0x60);
    if (lVar7 != 0) goto LAB_0108cac8;
LAB_0108cb9c:
    iVar5 = -0x8000;
  }
  else {
    if (*(char *)(*param_1 + 0xc5) != '\0') {
      sqlite3ErrorMsg(param_1,"corrupt database");
      param_3 = 0;
      goto LAB_0108cac0;
    }
    iVar5 = sqlite3FindDb(*param_1,param_3);
    if (iVar5 < 0) {
      sqlite3ErrorMsg(param_1,"unknown database %T",param_3);
    }
    lVar7 = *(long *)(lVar12 + 0x60);
    if (lVar7 == 0) goto LAB_0108cb9c;
LAB_0108cac8:
    iVar5 = -1;
    plVar9 = (long *)(*(long *)(lVar11 + 0x20) + 0x18);
    do {
      lVar10 = *plVar9;
      iVar5 = iVar5 + 1;
      plVar9 = plVar9 + 4;
    } while (lVar10 != lVar7);
  }
  local_b0 = iVar5 == 1;
  local_e0 = fixExprCb;
  pcStack_d8 = fixSelectCb;
  puVar1 = (undefined8 *)(*(long *)(*param_1 + 0x20) + (long)iVar5 * 0x20);
  local_d0 = sqlite3WalkWinDefnDummyCallback;
  local_a8 = *puVar1;
  pcStack_a0 = "view";
  uStack_b8 = puVar1[3];
  local_c8 = 0;
  local_c4 = 0;
  local_f0 = param_1;
  plStack_e8 = param_1;
  local_c0 = (undefined1 *)&local_f0;
  local_98 = param_4;
  iVar5 = sqlite3WalkSelect(&plStack_e8,param_6);
  if (iVar5 == 0) {
    bVar3 = *(byte *)((long)param_1 + 0x10c);
    *(uint *)(param_6 + 4) = *(uint *)(param_6 + 4) | 0x200000;
    if (bVar3 < 2) {
      lVar7 = sqlite3SelectDup(lVar11,param_6,1);
    }
    else {
      lVar7 = param_6;
      param_6 = 0;
    }
    *(long *)(lVar12 + 0x40) = lVar7;
    uVar6 = sqlite3ExprListDup(lVar11,param_5,1);
    cVar4 = *(char *)(lVar11 + 99);
    *(undefined8 *)(lVar12 + 0x20) = uVar6;
    *(undefined1 *)(lVar12 + 0x3f) = 2;
    if (cVar4 == '\0') {
      uStack_88._0_4_ = (int)param_1[0x20];
      iVar5 = 0;
      if (*(char *)param_1[0x1f] != ';') {
        iVar5 = (int)uStack_88;
      }
      local_90 = (byte *)(*param_2 + (long)(((int)(char *)param_1[0x1f] + iVar5) - (int)*param_2));
      do {
        local_90 = local_90 + -1;
      } while ((sqlite3CtypeMap[*local_90] & 1) != 0);
      uStack_88 = CONCAT44((int)((ulong)param_1[0x20] >> 0x20),1);
      sqlite3EndTable(param_1,0,&local_90,0,0);
    }
  }
LAB_0108c9d4:
  if (param_6 != 0) {
    clearSelect(lVar11,param_6,1);
  }
  if (1 < *(byte *)((long)param_1 + 0x10c)) {
    if (param_5 == (uint *)0x0) {
      return;
    }
    uVar2 = *param_5;
    pcStack_78 = renameUnmapExprCb;
    uStack_68 = 0;
    local_70 = 0;
    uStack_58 = 0;
    uStack_60 = 0;
    local_80 = param_1;
    if (0 < (int)uVar2) {
      lVar12 = 8;
      lVar7 = *(long *)(param_5 + 2);
      for (; ((lVar7 == 0 || (iVar5 = walkExpr(&local_80), iVar5 == 0)) && (1 < (int)uVar2));
          uVar2 = uVar2 - 1) {
        lVar12 = lVar12 + 0x18;
        lVar7 = *(long *)((long)param_5 + lVar12);
      }
      uVar2 = *param_5;
      if (0 < (int)uVar2) {
        uVar8 = 0;
        do {
          if (((*(byte *)((long)param_5 + uVar8 * 0x18 + 0x19) & 3) == 0) &&
             (plVar9 = (long *)param_1[0x31], plVar9 != (long *)0x0)) {
            do {
              if (*plVar9 == *(long *)(param_5 + uVar8 * 6 + 4)) {
                *plVar9 = 0;
                break;
              }
              plVar9 = (long *)plVar9[3];
            } while (plVar9 != (long *)0x0);
          }
          uVar8 = uVar8 + 1;
        } while (uVar8 != uVar2);
      }
    }
  }
  if (param_5 != (uint *)0x0) {
    exprListDeleteNN(lVar11,param_5);
  }
  return;
}

