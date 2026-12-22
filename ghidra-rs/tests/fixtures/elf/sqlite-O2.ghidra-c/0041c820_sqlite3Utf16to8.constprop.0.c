
undefined8 sqlite3Utf16to8_constprop_0(ulong param_1,undefined8 param_2,int param_3)

{
  undefined1 auVar1 [16];
  undefined8 uVar2;
  long in_FS_OFFSET;
  undefined1 local_58 [16];
  undefined1 local_48 [16];
  undefined1 local_38 [16];
  undefined8 local_28;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  auVar1._8_8_ = 0;
  auVar1._0_8_ = param_1;
  local_38 = auVar1 << 0x40;
  local_28 = 0;
  local_58 = (undefined1  [16])0x0;
  local_48 = (undefined1  [16])0x0;
  sqlite3VdbeMemSetStr(local_58,param_2,(long)param_3,2,0);
  if (((local_58[8] & 2) != 0) && (local_58[10] != '\x01')) {
    sqlite3VdbeMemTranslate(local_58,1);
  }
  if (*(char *)(param_1 + 99) == '\0') {
    uVar2 = local_48._0_8_;
  }
  else {
    if (((local_58[9] & 0x24) != 0) || (local_38._0_4_ != 0)) {
      vdbeMemClear(local_58);
    }
    uVar2 = 0;
  }
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar2;
}

