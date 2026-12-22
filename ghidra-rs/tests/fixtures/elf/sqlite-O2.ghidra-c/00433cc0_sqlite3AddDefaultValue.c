
void sqlite3AddDefaultValue(long *param_1,code *param_2,undefined8 param_3,undefined8 param_4)

{
  long lVar1;
  long lVar2;
  undefined8 uVar3;
  byte bVar4;
  undefined8 *puVar5;
  long in_FS_OFFSET;
  undefined1 local_88 [16];
  code *pcStack_78;
  undefined8 uStack_70;
  undefined4 uStack_68;
  short sStack_64;
  undefined2 uStack_62;
  undefined4 local_60;
  undefined4 uStack_5c;
  undefined1 local_58 [16];
  undefined8 local_48;
  long local_40;
  
  lVar1 = param_1[0x27];
  lVar2 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (lVar1 == 0) {
LAB_00433e1b:
    bVar4 = *(byte *)((long)param_1 + 0x10c);
joined_r0x00433e26:
    if (bVar4 < 2) {
      if (param_2 != (code *)0x0) goto LAB_00433dca;
    }
    else {
      local_60 = 0;
      uStack_5c = 0;
      uStack_70 = 0;
      uStack_68 = 0;
      sStack_64 = 0;
      uStack_62 = 0;
      local_88._8_8_ = renameUnmapExprCb;
      local_88._0_8_ = param_1;
      pcStack_78 = renameUnmapSelectCb;
      if (param_2 != (code *)0x0) {
        *(undefined1 *)((long)param_1 + 0x10c) = 3;
        goto LAB_00433e83;
      }
    }
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      return;
    }
  }
  else {
    sStack_64 = 4;
    if (*(char *)(lVar2 + 0xc5) != '\0') {
      sStack_64 = (*(char *)(lVar2 + 0xc4) != '\x01') + 4;
    }
    puVar5 = (undefined8 *)(((long)*(short *)(lVar1 + 0x36) + -1) * 0x10 + *(long *)(lVar1 + 8));
    local_60 = 0;
    local_88._8_8_ = exprNodeIsConstant;
    pcStack_78 = sqlite3SelectWalkFail;
    if ((param_2 == (code *)0x0) || (walkExpr(local_88,param_2), sStack_64 != 0)) {
      if ((*(byte *)((long)puVar5 + 0xe) & 0x60) != 0) {
        sqlite3ErrorMsg(param_1,"cannot use DEFAULT on a generated column");
        goto LAB_00433e1b;
      }
      pcStack_78 = (code *)0x0;
      uStack_70 = 0;
      uStack_68 = 0;
      sStack_64 = 0;
      uStack_62 = 0;
      local_60 = 0;
      uStack_5c = 0;
      local_58 = (undefined1  [16])0x0;
      local_48 = 0;
      local_88._1_15_ = SUB1615((undefined1  [16])0x0,1);
      local_88[0] = 0xb4;
      uVar3 = sqlite3DbSpanDup(lVar2,param_3,param_4);
      local_88._4_4_ = 0x1000;
      local_88._8_8_ = uVar3;
      pcStack_78 = param_2;
      uVar3 = exprDup(lVar2,local_88,1,0);
      if (local_88._8_8_ != 0) {
        sqlite3DbFreeNN(lVar2);
      }
      sqlite3ColumnSetExpr(param_1,lVar1,puVar5,uVar3);
      bVar4 = *(byte *)((long)param_1 + 0x10c);
      goto joined_r0x00433e26;
    }
    sqlite3ErrorMsg(param_1,"default value of column [%s] is not constant",*puVar5);
    bVar4 = *(byte *)((long)param_1 + 0x10c);
    if (1 < bVar4) {
      *(undefined1 *)((long)param_1 + 0x10c) = 3;
LAB_00433e83:
      pcStack_78 = renameUnmapSelectCb;
      local_88._8_8_ = renameUnmapExprCb;
      local_88._0_8_ = param_1;
      uStack_5c = 0;
      local_60 = 0;
      uStack_62 = 0;
      sStack_64 = 0;
      uStack_68 = 0;
      uStack_70 = 0;
      walkExpr(local_88,param_2);
      *(byte *)((long)param_1 + 0x10c) = bVar4;
    }
LAB_00433dca:
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      sqlite3ExprDeleteNN(lVar2,param_2);
      return;
    }
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

