
void sqlite3ExprCodeExprList_isra_0(long param_1,int *param_2,int param_3,int param_4,byte param_5)

{
  int iVar1;
  ushort uVar2;
  int iVar3;
  long *plVar4;
  char cVar5;
  int iVar6;
  char *pcVar7;
  byte bVar8;
  int iVar9;
  long lVar10;
  int iVar11;
  long *plVar12;
  long in_FS_OFFSET;
  undefined1 local_78 [8];
  code *local_70;
  code *pcStack_68;
  short local_54;
  undefined4 local_50;
  long local_40;
  
  bVar8 = param_5 & 0xfd;
  if (*(char *)(param_1 + 0x23) != '\0') {
    bVar8 = param_5;
  }
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  iVar9 = *param_2;
  if (iVar9 < 1) {
LAB_0047f300:
    if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
      __stack_chk_fail();
    }
    return;
  }
  plVar12 = (long *)(param_2 + 2);
  iVar11 = 0;
  plVar4 = *(long **)(param_1 + 0x10);
  cVar5 = 'O' - (param_5 & 1);
LAB_0047f21d:
  lVar10 = *plVar12;
  if ((bVar8 & 4) != 0) goto LAB_0047f2a0;
LAB_0047f225:
  do {
    if ((bVar8 & 2) == 0) break;
    do {
      local_50 = 0;
      local_54 = 2;
      local_70 = exprNodeIsConstant;
      pcStack_68 = sqlite3SelectWalkFail;
      if ((lVar10 != 0) && (walkExpr(local_78), local_54 == 0)) goto LAB_0047f1a0;
      iVar1 = param_3 + iVar11;
      iVar11 = iVar11 + 1;
      sqlite3ExprCodeRunJustOnce(param_1,lVar10,iVar1);
      if (iVar9 <= iVar11) goto LAB_0047f300;
      plVar12 = plVar12 + 3;
      lVar10 = *plVar12;
    } while ((bVar8 & 4) == 0);
LAB_0047f2a0:
    uVar2 = *(ushort *)((long)plVar12 + 0x14);
    if (uVar2 != 0) {
      if ((bVar8 & 8) == 0) goto LAB_0047f2d3;
      while (iVar9 = iVar9 + -1, iVar11 < iVar9) {
        while( true ) {
          uVar2 = *(ushort *)((long)plVar12 + 0x2c);
          plVar12 = plVar12 + 3;
          lVar10 = *plVar12;
          if (uVar2 == 0) goto LAB_0047f225;
          if ((bVar8 & 8) != 0) break;
LAB_0047f2d3:
          iVar1 = param_3 + iVar11;
          iVar11 = iVar11 + 1;
          sqlite3VdbeAddOp3(plVar4,cVar5,(uVar2 - 1) + param_4,iVar1,0);
          if (iVar9 <= iVar11) goto LAB_0047f300;
        }
      }
      goto LAB_0047f300;
    }
  } while( true );
LAB_0047f1a0:
  iVar1 = param_3 + iVar11;
  iVar11 = iVar11 + 1;
  iVar6 = sqlite3ExprCodeTarget(param_1,lVar10,iVar1);
  if (iVar1 != iVar6) {
    if ((param_5 & 1) != 0) {
      pcVar7 = &dummy_68;
      if (*(char *)(*plVar4 + 99) == '\0') {
        pcVar7 = (char *)(plVar4[0x12] + (long)((int)plVar4[0x13] + -1) * 0x18);
      }
      if ((((*pcVar7 == 'N') &&
           (iVar3 = *(int *)(pcVar7 + 0xc), iVar6 == *(int *)(pcVar7 + 4) + 1 + iVar3)) &&
          (iVar1 == *(int *)(pcVar7 + 8) + 1 + iVar3)) && (*(short *)(pcVar7 + 2) == 0)) {
        *(int *)(pcVar7 + 0xc) = iVar3 + 1;
        goto LAB_0047f210;
      }
    }
    sqlite3VdbeAddOp3(plVar4,cVar5,iVar6,iVar1,0);
  }
LAB_0047f210:
  plVar12 = plVar12 + 3;
  if (iVar9 <= iVar11) goto LAB_0047f300;
  goto LAB_0047f21d;
}

