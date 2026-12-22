
undefined4 sqlite3VdbeMemFinalize(undefined8 *param_1,long param_2)

{
  undefined1 auVar1 [16];
  long in_FS_OFFSET;
  undefined1 local_88 [16];
  undefined1 local_78 [16];
  undefined1 local_68 [16];
  undefined8 local_58;
  undefined1 *local_48;
  long lStack_40;
  undefined8 *local_38;
  undefined1 local_30 [16];
  undefined1 local_20 [16];
  long local_10;
  
  local_48 = local_88;
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  local_30 = (undefined1  [16])0x0;
  local_20 = (undefined1  [16])0x0;
  local_78 = (undefined1  [16])0x0;
  local_88._0_10_ = (unkuint10)1 << 0x40;
  local_88._10_6_ = 0;
  local_58 = 0;
  auVar1._8_8_ = 0;
  auVar1._0_8_ = param_1[5];
  local_68 = auVar1 << 0x40;
  lStack_40 = param_2;
  local_38 = param_1;
  (**(code **)(param_2 + 0x20))(&local_48);
  if (0 < *(int *)(param_1 + 4)) {
    sqlite3DbFreeNN(param_1[5],param_1[3]);
  }
  *param_1 = local_88._0_8_;
  param_1[1] = local_88._8_8_;
  param_1[6] = local_58;
  param_1[2] = local_78._0_8_;
  param_1[3] = local_78._8_8_;
  param_1[4] = local_68._0_8_;
  param_1[5] = local_68._8_8_;
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_30._12_4_;
}

