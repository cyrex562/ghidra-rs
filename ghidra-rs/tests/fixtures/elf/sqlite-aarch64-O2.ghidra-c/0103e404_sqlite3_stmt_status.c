
undefined4 sqlite3_stmt_status(long *param_1,int param_2,int param_3)

{
  undefined4 uVar1;
  int iVar2;
  long lVar3;
  long lVar4;
  undefined4 local_24;
  
  if (param_2 != 99) {
    uVar1 = *(undefined4 *)((long)param_1 + (long)param_2 * 4 + 0xd8);
    if (param_3 == 0) {
      return uVar1;
    }
    *(undefined4 *)((long)param_1 + (long)param_2 * 4 + 0xd8) = 0;
    return uVar1;
  }
  lVar4 = *param_1;
  local_24 = 0;
  *(undefined4 **)(lVar4 + 0x2f8) = &local_24;
  sqlite3VdbeClearObject(lVar4,param_1);
  if (*(long *)(lVar4 + 0x2f8) != 0) {
    measureAllocationSize(lVar4,param_1);
    goto LAB_0103e4f4;
  }
  if (param_1 < *(long **)(lVar4 + 0x1e8)) {
    if (param_1 < *(long **)(lVar4 + 0x1d8)) {
      if (param_1 < *(long **)(lVar4 + 0x1e0)) goto LAB_0103e48c;
      lVar3 = *(long *)(lVar4 + 0x1c0);
      *(long **)(lVar4 + 0x1c0) = param_1;
    }
    else {
      lVar3 = *(long *)(lVar4 + 0x1d0);
      *(long **)(lVar4 + 0x1d0) = param_1;
    }
    *param_1 = lVar3;
  }
  else {
LAB_0103e48c:
    if (sqlite3Config != 0) {
      iVar2 = (*DAT_01118580)(param_1);
      sqlite3Stat = sqlite3Stat - iVar2;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(param_1);
  }
LAB_0103e4f4:
  *(undefined8 *)(lVar4 + 0x2f8) = 0;
  return local_24;
}

