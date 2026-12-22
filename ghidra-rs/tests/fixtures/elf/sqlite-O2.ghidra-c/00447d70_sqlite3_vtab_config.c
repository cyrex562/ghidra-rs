
undefined8 sqlite3_vtab_config(long param_1,int param_2,undefined1 param_3)

{
  long lVar1;
  long *plVar2;
  undefined8 uVar3;
  long in_FS_OFFSET;
  
  lVar1 = *(long *)(in_FS_OFFSET + 0x28);
  plVar2 = *(long **)(param_1 + 0x230);
  if (plVar2 == (long *)0x0) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x23959,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
LAB_00447e38:
    *(undefined4 *)(param_1 + 0x50) = 0x15;
    sqlite3ErrorFinish(param_1,0x15);
    uVar3 = 0x15;
  }
  else {
    if (param_2 == 2) {
      *(undefined1 *)(*plVar2 + 0x1d) = 0;
    }
    else if (param_2 == 3) {
      *(undefined1 *)(*plVar2 + 0x1d) = 2;
    }
    else {
      if (param_2 != 1) {
        sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x2396b,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        goto LAB_00447e38;
      }
      *(undefined1 *)(*plVar2 + 0x1c) = param_3;
    }
    uVar3 = 0;
  }
  if (lVar1 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

