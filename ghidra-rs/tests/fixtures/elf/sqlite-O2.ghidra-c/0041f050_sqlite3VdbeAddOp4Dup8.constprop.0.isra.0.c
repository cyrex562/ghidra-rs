
void sqlite3VdbeAddOp4Dup8_constprop_0_isra_0
               (undefined8 *param_1,undefined4 param_2,uint param_3,undefined8 *param_4,
               undefined4 param_5)

{
  long lVar1;
  int iVar2;
  undefined8 *puVar3;
  long lVar4;
  
  puVar3 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,8);
  if (puVar3 != (undefined8 *)0x0) {
    *puVar3 = *param_4;
  }
  iVar2 = *(int *)(param_1 + 0x13);
  if (iVar2 < *(int *)((long)param_1 + 0x9c)) {
    *(int *)(param_1 + 0x13) = iVar2 + 1;
    lVar4 = (long)iVar2;
    lVar1 = param_1[0x12];
    *(char *)(lVar1 + lVar4 * 0x18) = (char)param_2;
    *(undefined2 *)(lVar1 + 2 + lVar4 * 0x18) = 0;
    *(undefined4 *)(lVar1 + 0xc + lVar4 * 0x18) = 0;
    *(undefined8 *)(lVar1 + 0x10 + lVar4 * 0x18) = 0;
    *(undefined1 *)(lVar1 + 1 + lVar4 * 0x18) = 0;
    *(ulong *)(lVar1 + 4 + lVar4 * 0x18) = (ulong)param_3 << 0x20;
  }
  else {
    iVar2 = growOp3(param_1,param_2,0,param_3,0);
  }
  sqlite3VdbeChangeP4(param_1,iVar2,puVar3,param_5);
  return;
}

