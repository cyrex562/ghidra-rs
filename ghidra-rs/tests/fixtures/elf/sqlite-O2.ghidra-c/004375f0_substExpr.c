
char * substExpr(long *param_1,char *param_2)

{
  uint uVar1;
  int *piVar2;
  long lVar3;
  undefined1 auVar4 [16];
  char cVar5;
  undefined8 uVar6;
  char *pcVar7;
  undefined8 *puVar8;
  char cVar9;
  char *pcVar10;
  int *piVar11;
  int iVar12;
  long in_FS_OFFSET;
  undefined1 local_88 [16];
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined1 local_58 [16];
  undefined8 local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == (char *)0x0) {
    pcVar7 = (char *)0x0;
    goto LAB_0043769d;
  }
  if (((*(uint *)(param_2 + 4) & 1) == 0) || (*(int *)(param_2 + 0x34) != (int)param_1[1])) {
    cVar5 = *param_2;
    if (cVar5 != -0x5a) goto LAB_00437636;
LAB_004376f0:
    if ((*(int *)(param_2 + 0x2c) != (int)param_1[1]) || ((*(uint *)(param_2 + 4) & 8) != 0))
    goto LAB_0043763e;
    pcVar7 = *(char **)(param_1[3] + (long)*(short *)(param_2 + 0x30) * 0x18 + 8);
    cVar5 = *pcVar7;
    cVar9 = cVar5;
    if (cVar5 == -0x51) {
      cVar9 = pcVar7[2];
    }
    if (cVar9 == -0x50) {
      iVar12 = **(int **)(pcVar7 + 0x20);
LAB_0043792e:
      if (iVar12 < 2) goto LAB_0043773c;
      lVar3 = *param_1;
      if ((pcVar7[5] & 8U) == 0) {
        sqlite3ErrorMsg(lVar3,"row value misused");
      }
      else if (*(int *)(lVar3 + 0x30) == 0) {
        sqlite3ErrorMsg(lVar3,"sub-select returns %d columns - expected %d",
                        **(undefined4 **)(*(long *)(pcVar7 + 0x20) + 0x20),1);
      }
    }
    else {
      if (cVar9 == -0x77) {
        iVar12 = **(int **)(*(long *)(pcVar7 + 0x20) + 0x20);
        goto LAB_0043792e;
      }
LAB_0043773c:
      lVar3 = *(long *)*param_1;
      if (((int)param_1[2] != 0) && (cVar5 != -0x5a)) {
        local_48 = 0;
        local_88._1_15_ = SUB1615((undefined1  [16])0x0,1);
        local_88[0] = 0xb2;
        auVar4 = local_88;
        local_68._0_12_ = SUB1612((undefined1  [16])0x0,0);
        local_68._12_4_ = *(undefined4 *)((long)param_1 + 0xc);
        local_88._8_8_ = SUB168((undefined1  [16])0x0,8);
        local_88._0_4_ = auVar4._0_4_;
        local_88._4_4_ = 0x20000;
        local_58 = (undefined1  [16])0x0;
        local_78._8_8_ = 0;
        local_78._0_8_ = pcVar7;
        pcVar7 = local_88;
      }
      pcVar7 = (char *)exprDup(lVar3,pcVar7,0,0);
      if (*(char *)(lVar3 + 99) == '\0') {
        if ((int)param_1[2] != 0) {
          *(uint *)(pcVar7 + 4) = *(uint *)(pcVar7 + 4) | 0x100000;
        }
        if ((param_2[4] & 1U) != 0) {
          sqlite3SetJoinExpr(pcVar7,*(undefined4 *)(param_2 + 0x34));
        }
        sqlite3ExprDeleteNN(lVar3,param_2);
        if ((*pcVar7 != -0x5a) && (*pcVar7 != 'p')) {
          puVar8 = (undefined8 *)sqlite3ExprCollSeq(*param_1,pcVar7);
          pcVar10 = "BINARY";
          if (puVar8 != (undefined8 *)0x0) {
            pcVar10 = (char *)*puVar8;
          }
          pcVar7 = (char *)sqlite3ExprAddCollateString(*param_1,pcVar7,pcVar10);
        }
        *(uint *)(pcVar7 + 4) = *(uint *)(pcVar7 + 4) & 0xfffffeff;
        goto LAB_0043769d;
      }
      if (pcVar7 != (char *)0x0) {
        sqlite3ExprDeleteNN(lVar3,pcVar7);
      }
    }
  }
  else {
    *(undefined4 *)(param_2 + 0x34) = *(undefined4 *)((long)param_1 + 0xc);
    cVar5 = *param_2;
    if (cVar5 == -0x5a) goto LAB_004376f0;
LAB_00437636:
    if ((cVar5 == -0x4e) && (*(int *)(param_2 + 0x2c) == (int)param_1[1])) {
      *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)((long)param_1 + 0xc);
    }
LAB_0043763e:
    uVar6 = substExpr(param_1,*(undefined8 *)(param_2 + 0x10));
    *(undefined8 *)(param_2 + 0x10) = uVar6;
    uVar6 = substExpr(param_1,*(undefined8 *)(param_2 + 0x18));
    piVar2 = *(int **)(param_2 + 0x20);
    *(undefined8 *)(param_2 + 0x18) = uVar6;
    uVar1 = *(uint *)(param_2 + 4);
    if ((uVar1 & 0x800) == 0) {
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        iVar12 = 0;
        piVar11 = piVar2 + 2;
        do {
          iVar12 = iVar12 + 1;
          uVar6 = substExpr(param_1,*(undefined8 *)piVar11);
          *(undefined8 *)piVar11 = uVar6;
          piVar11 = piVar11 + 6;
        } while (iVar12 < *piVar2);
        uVar1 = *(uint *)(param_2 + 4);
      }
    }
    else if (piVar2 != (int *)0x0) {
      substSelect_part_0(param_1,piVar2,1);
      uVar1 = *(uint *)(param_2 + 4);
    }
    if ((uVar1 & 0x1000000) != 0) {
      lVar3 = *(long *)(param_2 + 0x40);
      uVar6 = substExpr(param_1,*(undefined8 *)(lVar3 + 0x48));
      piVar2 = *(int **)(lVar3 + 0x10);
      *(undefined8 *)(lVar3 + 0x48) = uVar6;
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        iVar12 = 0;
        piVar11 = piVar2 + 2;
        do {
          iVar12 = iVar12 + 1;
          uVar6 = substExpr(param_1,*(undefined8 *)piVar11);
          *(undefined8 *)piVar11 = uVar6;
          piVar11 = piVar11 + 6;
        } while (iVar12 < *piVar2);
      }
      piVar2 = *(int **)(lVar3 + 0x18);
      if ((piVar2 != (int *)0x0) && (0 < *piVar2)) {
        iVar12 = 0;
        piVar11 = piVar2 + 2;
        do {
          iVar12 = iVar12 + 1;
          uVar6 = substExpr(param_1,*(undefined8 *)piVar11);
          *(undefined8 *)piVar11 = uVar6;
          piVar11 = piVar11 + 6;
        } while (iVar12 < *piVar2);
      }
    }
  }
  pcVar7 = param_2;
LAB_0043769d:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return pcVar7;
}

