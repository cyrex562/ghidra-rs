
undefined1 * sqlite3_vmprintf(undefined8 param_1,undefined8 *param_2)

{
  int iVar1;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  undefined8 local_88;
  undefined1 *local_80;
  undefined8 local_78;
  uint local_70;
  undefined2 local_6c;
  undefined1 auStack_66 [70];
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    local_80 = auStack_66;
    local_70 = 0;
    local_78 = 0x3b9aca0000000046;
    uStack_a8 = param_2[1];
    local_b0 = *param_2;
    uStack_98 = param_2[3];
    uStack_a0 = param_2[2];
    local_88 = 0;
    local_6c = 0;
    sqlite3_str_vappendf(&local_88,param_1,&local_b0);
    if (local_80 != (undefined1 *)0x0) {
      local_80[local_70] = 0;
      if ((local_78._4_4_ != 0) && ((local_6c._1_1_ >> 2 & 1) == 0)) {
        local_80 = (undefined1 *)strAccumFinishRealloc(&local_88);
      }
    }
  }
  else {
    local_80 = (undefined1 *)0x0;
  }
  return local_80;
}

