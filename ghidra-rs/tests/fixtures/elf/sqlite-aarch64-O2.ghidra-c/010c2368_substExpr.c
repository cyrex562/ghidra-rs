
char * substExpr(long *param_1,char *param_2)

{
  char cVar1;
  int iVar2;
  undefined8 uVar3;
  undefined8 *puVar4;
  char *pcVar5;
  char cVar6;
  char *pcVar7;
  long lVar8;
  int *piVar9;
  long lVar10;
  long lVar11;
  char local_90 [16];
  char *local_80;
  undefined8 uStack_78;
  undefined8 local_70;
  long lStack_68;
  undefined8 uStack_60;
  undefined8 uStack_58;
  undefined8 local_50;
  
  if (param_2 == (char *)0x0) {
    return (char *)0x0;
  }
  if (((*(uint *)(param_2 + 4) & 1) != 0) && (*(int *)(param_2 + 0x34) == (int)param_1[1])) {
    *(undefined4 *)(param_2 + 0x34) = *(undefined4 *)((long)param_1 + 0xc);
  }
  if (*param_2 == -0x4e) {
    if (*(int *)(param_2 + 0x2c) == (int)param_1[1]) {
      *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)((long)param_1 + 0xc);
    }
LAB_010c24b4:
    uVar3 = substExpr(param_1,*(undefined8 *)(param_2 + 0x10));
    *(undefined8 *)(param_2 + 0x10) = uVar3;
    uVar3 = substExpr(param_1,*(undefined8 *)(param_2 + 0x18));
    piVar9 = *(int **)(param_2 + 0x20);
    *(undefined8 *)(param_2 + 0x18) = uVar3;
    if (((byte)param_2[5] >> 3 & 1) == 0) {
      if ((piVar9 != (int *)0x0) && (0 < *piVar9)) {
        lVar8 = 0;
        lVar10 = 8;
        do {
          uVar3 = substExpr(param_1,*(undefined8 *)((long)piVar9 + lVar10));
          iVar2 = *piVar9;
          lVar8 = lVar8 + 1;
          *(undefined8 *)((long)piVar9 + lVar10) = uVar3;
          lVar10 = lVar10 + 0x18;
        } while (lVar8 < iVar2);
      }
    }
    else {
      substSelect(param_1,piVar9,1);
    }
    if ((param_2[7] & 1U) != 0) {
      lVar8 = *(long *)(param_2 + 0x40);
      uVar3 = substExpr(param_1,*(undefined8 *)(lVar8 + 0x48));
      piVar9 = *(int **)(lVar8 + 0x10);
      *(undefined8 *)(lVar8 + 0x48) = uVar3;
      if ((piVar9 != (int *)0x0) && (0 < *piVar9)) {
        lVar10 = 0;
        lVar11 = 8;
        do {
          uVar3 = substExpr(param_1,*(undefined8 *)((long)piVar9 + lVar11));
          iVar2 = *piVar9;
          lVar10 = lVar10 + 1;
          *(undefined8 *)((long)piVar9 + lVar11) = uVar3;
          lVar11 = lVar11 + 0x18;
        } while (lVar10 < iVar2);
      }
      piVar9 = *(int **)(lVar8 + 0x18);
      if ((piVar9 != (int *)0x0) && (0 < *piVar9)) {
        lVar8 = 0;
        lVar10 = 8;
        do {
          uVar3 = substExpr(param_1,*(undefined8 *)((long)piVar9 + lVar10));
          iVar2 = *piVar9;
          lVar8 = lVar8 + 1;
          *(undefined8 *)((long)piVar9 + lVar10) = uVar3;
          lVar10 = lVar10 + 0x18;
        } while (lVar8 < iVar2);
      }
    }
    return param_2;
  }
  if (((*param_2 != -0x5a) || ((*(uint *)(param_2 + 4) >> 3 & 1) != 0)) ||
     (*(int *)(param_2 + 0x2c) != (int)param_1[1])) goto LAB_010c24b4;
  pcVar5 = *(char **)(param_1[3] + (long)(int)*(short *)(param_2 + 0x30) * 0x18 + 8);
  cVar1 = *pcVar5;
  cVar6 = cVar1;
  if (cVar1 == -0x51) {
    cVar6 = pcVar5[2];
  }
  pcVar7 = pcVar5;
  if (cVar6 != -0x50) {
    if (cVar6 != -0x77) goto LAB_010c2424;
    pcVar7 = *(char **)(pcVar5 + 0x20);
  }
  if (1 < **(int **)(pcVar7 + 0x20)) {
    lVar8 = *param_1;
    if (((byte)pcVar5[5] >> 3 & 1) == 0) {
      sqlite3ErrorMsg(lVar8,"row value misused");
      return param_2;
    }
    if (*(int *)(lVar8 + 0x30) == 0) {
      sqlite3ErrorMsg(lVar8,"sub-select returns %d columns - expected %d",
                      **(undefined4 **)(*(long *)(pcVar5 + 0x20) + 0x20),1);
      return param_2;
    }
    return param_2;
  }
LAB_010c2424:
  lVar8 = *(long *)*param_1;
  pcVar7 = pcVar5;
  if ((cVar1 != -0x5a) && ((int)param_1[2] != 0)) {
    local_50 = 0;
    local_90[8] = '\0';
    local_90[9] = '\0';
    local_90[10] = '\0';
    local_90[0xb] = '\0';
    local_90[0xc] = '\0';
    local_90[0xd] = '\0';
    local_90[0xe] = '\0';
    local_90[0xf] = '\0';
    uStack_78 = 0;
    local_70 = 0;
    uStack_58 = 0;
    uStack_60 = 0;
    lStack_68 = (ulong)*(uint *)((long)param_1 + 0xc) << 0x20;
    local_90[0] = -0x4e;
    local_90[1] = '\0';
    local_90[2] = '\0';
    local_90[3] = '\0';
    local_90[4] = '\0';
    local_90[5] = '\0';
    local_90[6] = '\x02';
    local_90[7] = '\0';
    pcVar7 = local_90;
    local_80 = pcVar5;
  }
  pcVar5 = (char *)exprDup(lVar8,pcVar7,0,0);
  if (*(char *)(lVar8 + 99) != '\0') {
    if (pcVar5 == (char *)0x0) {
      return param_2;
    }
    sqlite3ExprDeleteNN(lVar8,pcVar5);
    return param_2;
  }
  if ((int)param_1[2] != 0) {
    *(uint *)(pcVar5 + 4) = *(uint *)(pcVar5 + 4) | 0x100000;
  }
  if ((param_2[4] & 1U) != 0) {
    sqlite3SetJoinExpr(pcVar5,*(undefined4 *)(param_2 + 0x34));
  }
  sqlite3ExprDeleteNN(lVar8,param_2);
  if ((*pcVar5 != 'p') && (*pcVar5 != -0x5a)) {
    puVar4 = (undefined8 *)sqlite3ExprCollSeq(*param_1,pcVar5);
    if (puVar4 == (undefined8 *)0x0) {
      pcVar7 = "BINARY";
    }
    else {
      pcVar7 = (char *)*puVar4;
    }
    pcVar5 = (char *)sqlite3ExprAddCollateString(*param_1,pcVar5,pcVar7);
  }
  *(uint *)(pcVar5 + 4) = *(uint *)(pcVar5 + 4) & 0xfffffeff;
  return pcVar5;
}

