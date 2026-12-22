
void resolveAlias(long *param_1,long param_2,int param_3,char *param_4,uint param_5)

{
  long lVar1;
  long lVar2;
  uint uVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  long in_FS_OFFSET;
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  long local_20;
  
  lVar1 = *(long *)(param_2 + 8 + (long)param_3 * 0x18);
  lVar2 = *param_1;
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  if (lVar1 == 0) {
    puVar4 = (undefined8 *)0x0;
    if (*(char *)(lVar2 + 99) == '\0') goto LAB_00421f69;
  }
  else {
    puVar4 = (undefined8 *)exprDup(lVar2,lVar1,0,0);
    if (*(char *)(lVar2 + 99) == '\0') {
      if (param_5 != 0) {
        local_58 = ZEXT816(0x4048a0) << 0x40;
        local_38 = ZEXT416(param_5) << 0x40;
        local_48 = (undefined1  [16])0x0;
        if (puVar4 != (undefined8 *)0x0) {
          walkExpr(local_58,puVar4);
        }
      }
LAB_00421f69:
      if (*param_4 == 'p') {
        puVar4 = (undefined8 *)
                 sqlite3ExprAddCollateString(param_1,puVar4,*(undefined8 *)(param_4 + 8));
      }
      *(uint *)(param_4 + 4) = *(uint *)(param_4 + 4) | 0x8000000;
      sqlite3ExprDeleteNN(lVar2,param_4);
      uVar5 = puVar4[1];
      *(undefined8 *)param_4 = *puVar4;
      *(undefined8 *)(param_4 + 8) = uVar5;
      uVar5 = puVar4[3];
      *(undefined8 *)(param_4 + 0x10) = puVar4[2];
      *(undefined8 *)(param_4 + 0x18) = uVar5;
      uVar5 = puVar4[5];
      *(undefined8 *)(param_4 + 0x20) = puVar4[4];
      *(undefined8 *)(param_4 + 0x28) = uVar5;
      uVar5 = puVar4[7];
      *(undefined8 *)(param_4 + 0x30) = puVar4[6];
      *(undefined8 *)(param_4 + 0x38) = uVar5;
      *(undefined8 *)(param_4 + 0x40) = puVar4[8];
      uVar3 = *(uint *)(param_4 + 4);
      if (((uVar3 & 0x400) == 0) && (*(long *)(param_4 + 8) != 0)) {
        uVar5 = sqlite3DbStrDup(lVar2);
        *(undefined8 *)(param_4 + 8) = uVar5;
        uVar3 = *(uint *)(param_4 + 4) | 0x10000;
        *(uint *)(param_4 + 4) = uVar3;
      }
      if (((uVar3 & 0x1000000) != 0) && (*(long *)(param_4 + 0x40) != 0)) {
        *(char **)(*(long *)(param_4 + 0x40) + 0x70) = param_4;
      }
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3DbFreeNN(lVar2,puVar4);
        return;
      }
      goto LAB_004220b7;
    }
    if (puVar4 != (undefined8 *)0x0) {
      if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
        sqlite3ExprDeleteNN(lVar2,puVar4);
        return;
      }
      goto LAB_004220b7;
    }
  }
  if (local_20 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_004220b7:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

