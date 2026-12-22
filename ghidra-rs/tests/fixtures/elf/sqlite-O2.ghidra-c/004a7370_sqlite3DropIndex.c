
void sqlite3DropIndex(long *param_1,long param_2,undefined8 param_3)

{
  long *plVar1;
  long lVar2;
  undefined8 *puVar3;
  int iVar4;
  undefined8 *puVar5;
  undefined8 *puVar6;
  undefined8 extraout_RDX;
  ulong uVar7;
  undefined8 extraout_RDX_00;
  undefined8 extraout_RDX_01;
  undefined8 extraout_RDX_02;
  undefined8 extraout_RDX_03;
  undefined8 extraout_RDX_04;
  undefined8 extraout_RDX_05;
  undefined8 extraout_RDX_06;
  undefined8 uVar8;
  long lVar9;
  undefined8 uVar10;
  long lVar11;
  ulong uVar12;
  undefined8 *puVar13;
  undefined1 auVar14 [16];
  undefined8 uStack_50;
  
  lVar2 = *param_1;
  uStack_50 = param_3;
  if ((*(char *)(lVar2 + 99) != '\0') ||
     (iVar4 = sqlite3ReadSchema(), uStack_50 = extraout_RDX, iVar4 != 0)) goto LAB_004a738a;
  uVar10 = *(undefined8 *)(param_2 + 0x10);
  puVar5 = (undefined8 *)sqlite3FindIndex(lVar2,*(undefined8 *)(param_2 + 0x18),uVar10);
  if (puVar5 == (undefined8 *)0x0) {
    if ((int)param_3 == 0) {
      sqlite3ErrorMsg(param_1,"no such index: %S",param_2 + 8);
      uStack_50 = extraout_RDX_03;
    }
    else {
      sqlite3CodeVerifyNamedSchema(param_1,uVar10);
      sqlite3ForceNotReadOnly(param_1);
      uStack_50 = extraout_RDX_05;
    }
    *(undefined1 *)((long)param_1 + 0x1d) = 1;
    goto LAB_004a738a;
  }
  if ((*(byte *)((long)puVar5 + 99) & 3) != 0) {
    sqlite3ErrorMsg(param_1,
                    "index associated with UNIQUE or PRIMARY KEY constraint cannot be dropped",0);
    uStack_50 = extraout_RDX_04;
    goto LAB_004a738a;
  }
  lVar9 = puVar5[6];
  puVar3 = *(undefined8 **)(lVar2 + 0x20);
  if (lVar9 == 0) {
    puVar13 = (undefined8 *)puVar5[3];
    uVar10 = puVar3[-0x20000];
    iVar4 = sqlite3AuthCheck(param_1,9,"sqlite_master",0);
    uStack_50 = extraout_RDX_06;
    if (iVar4 != 0) goto LAB_004a738a;
    uVar8 = 10;
    lVar9 = -0x100000;
    uVar12 = 0xffff8000;
  }
  else {
    if (lVar9 == puVar3[3]) {
      puVar13 = (undefined8 *)puVar5[3];
      uVar10 = *puVar3;
      lVar9 = 0;
      uVar12 = 0;
    }
    else {
      uVar12 = 1;
      do {
        uVar7 = uVar12;
        puVar6 = puVar3 + 4;
        plVar1 = puVar3 + 7;
        uVar12 = uVar7 + 1;
        puVar3 = puVar6;
      } while (lVar9 != *plVar1);
      puVar13 = (undefined8 *)puVar5[3];
      uVar10 = *puVar6;
      uVar12 = uVar7 & 0xffffffff;
      if ((int)uVar7 == 1) {
        iVar4 = sqlite3AuthCheck(param_1,9,"sqlite_temp_master",0);
        uStack_50 = extraout_RDX_02;
        if (iVar4 != 0) goto LAB_004a738a;
        lVar9 = 0x20;
        uVar8 = 0xc;
        goto LAB_004a7483;
      }
      lVar9 = uVar7 << 5;
    }
    iVar4 = sqlite3AuthCheck(param_1,9,"sqlite_master",0);
    uStack_50 = extraout_RDX_00;
    if (iVar4 != 0) goto LAB_004a738a;
    uVar8 = 10;
  }
LAB_004a7483:
  iVar4 = sqlite3AuthCheck(param_1,uVar8,*puVar5,*puVar13,uVar10);
  uStack_50 = extraout_RDX_01;
  if (iVar4 == 0) {
    lVar11 = param_1[2];
    if (lVar11 == 0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      auVar14 = sqlite3VdbeCreate(param_1);
      uStack_50 = auVar14._8_8_;
      lVar11 = auVar14._0_8_;
      if (lVar11 == 0) goto LAB_004a738a;
    }
    sqlite3BeginWriteOperation(param_1,1,uVar12);
    sqlite3NestedParse(param_1,"DELETE FROM %Q.sqlite_master WHERE name=%Q AND type=\'index\'",
                       *(undefined8 *)(*(long *)(lVar2 + 0x20) + lVar9),*puVar5);
    sqlite3ClearStatTables(param_1,uVar12,&DAT_004b82de,*puVar5);
    sqlite3VdbeAddOp3(param_1[2],0x62,uVar12,1,
                      **(int **)(*(long *)(*param_1 + 0x20) + 0x18 + lVar9) + 1);
    uStack_50 = 0x4a753c;
    destroyRootPage(param_1,*(undefined4 *)(puVar5 + 0xb),uVar12);
    sqlite3VdbeAddOp4(lVar11,0x96,uVar12,0,0,*puVar5,0);
  }
LAB_004a738a:
  sqlite3SrcListDelete(lVar2,param_2,uStack_50);
  return;
}

