
undefined4 sqlite3_declare_vtab(long param_1,undefined8 param_2)

{
  int *piVar1;
  undefined1 uVar2;
  long *plVar3;
  long lVar4;
  code *pcVar5;
  long lVar6;
  int iVar7;
  undefined4 uVar8;
  long lVar9;
  long lVar10;
  long *plVar11;
  long in_FS_OFFSET;
  bool bVar12;
  ulong extraout_XMM0_Qa;
  ulong uVar13;
  undefined8 extraout_XMM0_Qb;
  undefined8 extraout_XMM0_Qb_00;
  undefined8 uVar15;
  undefined1 auVar14 [16];
  long local_1e0;
  long local_1d8 [23];
  undefined4 local_120;
  undefined1 local_cc;
  long local_a0;
  long local_40;
  
  plVar3 = *(long **)(param_1 + 0x230);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_1e0 = 0;
  if ((plVar3 == (long *)0x0) || ((int)plVar3[3] != 0)) {
    *(undefined4 *)(param_1 + 0x50) = 0x15;
    uVar8 = 0x15;
    sqlite3ErrorFinish(param_1,0x15);
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x23770,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    goto LAB_004a6610;
  }
  lVar4 = plVar3[1];
  uVar2 = *(undefined1 *)(param_1 + 0xc5);
  *(undefined1 *)(param_1 + 0xc5) = 0;
  plVar11 = local_1d8;
  for (lVar9 = 0x32; lVar9 != 0; lVar9 = lVar9 + -1) {
    *plVar11 = 0;
    plVar11 = plVar11 + 1;
  }
  local_cc = 1;
  local_120 = 1;
  local_1d8[0] = param_1;
  iVar7 = sqlite3RunParser_constprop_0(local_1d8,param_2,&local_1e0);
  lVar6 = local_a0;
  lVar9 = local_1e0;
  if ((((iVar7 == 0) && (local_a0 != 0)) && (*(char *)(param_1 + 99) == '\0')) &&
     (*(char *)(local_a0 + 0x3f) == '\0')) {
    bVar12 = false;
    if (*(long *)(lVar4 + 8) == 0) {
      lVar9 = *(long *)(local_a0 + 0x50);
      *(undefined8 *)(lVar4 + 8) = *(undefined8 *)(local_a0 + 8);
      uVar13 = extraout_XMM0_Qa;
      uVar15 = extraout_XMM0_Qb;
      if (lVar9 != 0) {
        uVar13 = exprListDeleteNN(param_1);
        uVar15 = extraout_XMM0_Qb_00;
      }
      auVar14._8_8_ = uVar15;
      auVar14._0_8_ = uVar13 & 0xffffffffffff0000 | (ulong)*(ushort *)(lVar6 + 0x36);
      auVar14 = pshuflw(auVar14,auVar14,0);
      lVar9 = *(long *)(lVar6 + 0x10);
      *(uint *)(lVar4 + 0x30) = *(uint *)(lVar4 + 0x30) | *(uint *)(lVar6 + 0x30) & 0x280;
      *(int *)(lVar4 + 0x36) = auVar14._0_4_;
      *(undefined2 *)(lVar6 + 0x36) = 0;
      *(undefined8 *)(lVar6 + 8) = 0;
      if (((*(byte *)(lVar6 + 0x30) & 0x80) != 0) &&
         (*(long *)(**(long **)(*plVar3 + 8) + 0x68) != 0)) {
        if (lVar9 != 0) {
          lVar10 = lVar9;
          do {
            if ((*(byte *)(lVar10 + 99) & 3) == 2) {
              bVar12 = *(short *)(lVar10 + 0x5e) != 1;
              goto LAB_004a6786;
            }
            lVar10 = *(long *)(lVar10 + 0x28);
          } while (lVar10 != 0);
        }
                    /* WARNING: Does not return */
        pcVar5 = (code *)invalidInstructionException();
        (*pcVar5)();
      }
      if (lVar9 != 0) {
LAB_004a6786:
        *(long *)(lVar4 + 0x10) = lVar9;
        *(undefined8 *)(lVar6 + 0x10) = 0;
        *(long *)(lVar9 + 0x18) = lVar4;
      }
    }
    *(undefined4 *)(plVar3 + 3) = 1;
  }
  else {
    if (local_1e0 == 0) {
      sqlite3ErrorWithMsg(param_1,1,0,0);
    }
    else {
      sqlite3ErrorWithMsg(param_1,1,&DAT_004b7643,local_1e0);
      sqlite3DbFreeNN(param_1,lVar9);
    }
    bVar12 = true;
  }
  local_cc = 0;
  if (local_1d8[2] != 0) {
    if ((*(int *)(local_1d8[2] + 0x24) == 0x2df20da3) ||
       (*(int *)(local_1d8[2] + 0x24) == 0x319c2973)) {
      sqlite3VdbeReset(local_1d8[2]);
    }
    sqlite3VdbeDelete(local_1d8[2]);
  }
  if (local_a0 != 0) {
    if (*(long *)(param_1 + 0x2f8) == 0) {
      piVar1 = (int *)(local_a0 + 0x2c);
      *piVar1 = *piVar1 + -1;
      if (*piVar1 != 0) goto LAB_004a65f2;
    }
    deleteTable(param_1);
  }
LAB_004a65f2:
  sqlite3ParserReset(local_1d8);
  *(undefined1 *)(param_1 + 0xc5) = uVar2;
  if ((*(char *)(param_1 + 99) != '\0') || (uVar8 = 0, bVar12)) {
    uVar8 = apiHandleError(param_1,bVar12);
  }
LAB_004a6610:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar8;
}

