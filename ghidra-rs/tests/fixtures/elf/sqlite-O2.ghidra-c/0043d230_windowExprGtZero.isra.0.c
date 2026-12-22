
bool windowExprGtZero_isra_0(long param_1,long param_2)

{
  long lVar1;
  int iVar2;
  bool bVar3;
  long in_FS_OFFSET;
  long local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_28 = 0;
  if (param_2 != 0) {
    valueFromExpr_constprop_0(param_1,param_2,*(undefined1 *)(param_1 + 0x60),0x43,&local_28);
    lVar1 = local_28;
    if (local_28 != 0) {
      iVar2 = sqlite3VdbeIntValue(local_28);
      bVar3 = 0 < iVar2;
      if (((*(byte *)(lVar1 + 9) & 0x24) != 0) || (*(int *)(lVar1 + 0x20) != 0)) {
        vdbeMemClear(lVar1);
      }
      sqlite3DbFreeNN(*(undefined8 *)(lVar1 + 0x28),lVar1);
      goto LAB_0043d29e;
    }
  }
  bVar3 = false;
LAB_0043d29e:
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return bVar3;
}

