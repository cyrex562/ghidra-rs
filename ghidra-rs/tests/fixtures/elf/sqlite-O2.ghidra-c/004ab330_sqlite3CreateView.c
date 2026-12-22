
void sqlite3CreateView(long *param_1,long *param_2,undefined8 param_3,undefined8 param_4,
                      long param_5,long param_6,undefined8 param_7,uint param_8)

{
  long lVar1;
  long lVar2;
  byte *pbVar3;
  long lVar4;
  ulong uVar5;
  undefined8 *puVar6;
  char *pcVar7;
  long lVar8;
  undefined8 uVar9;
  long lVar10;
  ulong extraout_RDX;
  ulong extraout_RDX_00;
  ulong extraout_RDX_01;
  ulong extraout_RDX_02;
  int iVar11;
  long in_FS_OFFSET;
  undefined1 auVar12 [16];
  undefined8 local_c0;
  byte *local_b8;
  undefined4 uStack_b0;
  undefined4 uStack_ac;
  long *local_a8;
  long *plStack_a0;
  code *local_98;
  code *pcStack_90;
  code *local_88;
  undefined4 local_80;
  undefined2 local_7c;
  long **local_78;
  undefined8 local_70;
  undefined1 local_68;
  undefined8 local_60;
  char *local_58;
  undefined8 local_50;
  long local_40;
  
  lVar1 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_c0 = 0;
  if ((short)param_1[0x21] < 1) {
    uVar5 = (ulong)param_8;
    sqlite3StartTable();
    lVar2 = param_1[0x27];
    if ((lVar2 == 0) || ((int)param_1[6] != 0)) goto LAB_004ab5c0;
    *(uint *)(lVar2 + 0x30) = *(uint *)(lVar2 + 0x30) | 0x200;
    sqlite3TwoPartName(param_1,param_3,param_4,&local_c0);
    lVar8 = *(long *)(lVar2 + 0x60);
    if (lVar8 == 0) {
      local_68 = false;
      lVar10 = -0x100000;
    }
    else if (lVar8 == *(long *)(*(long *)(lVar1 + 0x20) + 0x18)) {
      local_68 = false;
      lVar10 = 0;
    }
    else {
      iVar11 = 0;
      lVar4 = 0x20;
      do {
        lVar10 = lVar4;
        iVar11 = iVar11 + 1;
        lVar4 = lVar10 + 0x20;
      } while (lVar8 != *(long *)(*(long *)(lVar1 + 0x20) + 0x18 + lVar10));
      local_68 = iVar11 == 1;
    }
    puVar6 = (undefined8 *)(lVar10 + *(long *)(*param_1 + 0x20));
    local_60 = *puVar6;
    local_70 = puVar6[3];
    local_58 = "view";
    local_50 = local_c0;
    local_80 = 0;
    local_88 = sqlite3WalkWinDefnDummyCallback;
    local_7c = 0;
    local_78 = &local_a8;
    local_98 = fixExprCb;
    pcStack_90 = fixSelectCb;
    local_a8 = param_1;
    plStack_a0 = param_1;
    iVar11 = sqlite3WalkSelect(&plStack_a0,param_6);
    uVar5 = extraout_RDX;
    if (iVar11 != 0) goto LAB_004ab5c0;
    *(uint *)(param_6 + 4) = *(uint *)(param_6 + 4) | 0x200000;
    if (*(byte *)((long)param_1 + 0x10c) < 2) {
      uVar9 = sqlite3SelectDup(lVar1,param_6,1);
      *(undefined8 *)(lVar2 + 0x40) = uVar9;
      auVar12 = sqlite3ExprListDup(lVar1,param_5,1);
      uVar5 = auVar12._8_8_;
      *(undefined1 *)(lVar2 + 0x3f) = 2;
      *(long *)(lVar2 + 0x20) = auVar12._0_8_;
      if (*(char *)(lVar1 + 99) == '\0') goto LAB_004ab531;
      goto LAB_004ab5c0;
    }
    *(long *)(lVar2 + 0x40) = param_6;
    param_6 = 0;
    auVar12 = sqlite3ExprListDup(lVar1,param_5,1);
    uVar5 = auVar12._8_8_;
    *(undefined1 *)(lVar2 + 0x3f) = 2;
    *(long *)(lVar2 + 0x20) = auVar12._0_8_;
    if (*(char *)(lVar1 + 99) == '\0') {
LAB_004ab531:
      pcVar7 = (char *)param_1[0x1f];
      if (*pcVar7 != ';') {
        pcVar7 = pcVar7 + *(uint *)(param_1 + 0x20);
      }
      lVar2 = *param_2;
      lVar8 = (long)((int)pcVar7 - (int)lVar2);
      local_b8 = (byte *)(lVar2 + -1 + lVar8);
      if ((sqlite3CtypeMap[*local_b8] & 1) != 0) {
        pbVar3 = (byte *)(lVar2 + -2 + lVar8);
        do {
          local_b8 = pbVar3;
          pbVar3 = local_b8 + -1;
        } while ((sqlite3CtypeMap[*local_b8] & 1) != 0);
      }
      _uStack_b0 = CONCAT44((int)((ulong)param_1[0x20] >> 0x20),1);
      sqlite3EndTable(param_1,0,&local_b8,0,0);
      uVar5 = extraout_RDX_00;
      goto LAB_004ab5c0;
    }
  }
  else {
    sqlite3ErrorMsg(param_1,"parameters are not allowed in views");
    uVar5 = extraout_RDX_02;
LAB_004ab5c0:
    if (param_6 != 0) {
      clearSelect(lVar1,param_6,1);
      uVar5 = extraout_RDX_01;
    }
  }
  if (*(byte *)((long)param_1 + 0x10c) < 2) {
    if (param_5 == 0) goto LAB_004ab5f9;
  }
  else {
    if (param_5 == 0) goto LAB_004ab5f9;
    sqlite3RenameExprlistUnmap_part_0(param_1,param_5,uVar5);
  }
  exprListDeleteNN(lVar1,param_5);
LAB_004ab5f9:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

