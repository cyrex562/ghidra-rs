
undefined1 *
sqlite3_mprintf(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
               undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  int iVar1;
  undefined1 *puVar2;
  undefined1 auStack_130 [8];
  undefined8 local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined1 *local_f0;
  undefined1 **ppuStack_e8;
  undefined1 *puStack_e0;
  undefined8 uStack_d8;
  undefined1 *local_b0;
  undefined1 **ppuStack_a8;
  undefined1 *puStack_a0;
  undefined8 uStack_98;
  undefined8 local_88;
  undefined1 *local_80;
  undefined8 local_78;
  uint local_70;
  undefined2 local_6c;
  undefined1 auStack_66 [70];
  
  local_128 = param_2;
  uStack_120 = param_3;
  local_118 = param_4;
  uStack_110 = param_5;
  local_108 = param_6;
  uStack_100 = param_7;
  local_f8 = param_8;
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    ppuStack_e8 = &local_f0;
    puStack_e0 = auStack_130;
    uStack_d8 = 0xffffff80ffffffc8;
    local_f0 = (undefined1 *)register0x00000008;
    iVar1 = sqlite3_initialize();
    if (iVar1 == 0) {
      local_80 = auStack_66;
      local_70 = 0;
      local_78 = 0x3b9aca0000000046;
      local_88 = 0;
      local_6c = 0;
      ppuStack_a8 = ppuStack_e8;
      local_b0 = local_f0;
      uStack_98 = uStack_d8;
      puStack_a0 = puStack_e0;
      sqlite3_str_vappendf(&local_88,param_1,&local_b0);
      if (local_80 != (undefined1 *)0x0) {
        local_80[local_70] = 0;
        if ((local_78._4_4_ != 0) && ((local_6c._1_1_ >> 2 & 1) == 0)) {
          puVar2 = (undefined1 *)strAccumFinishRealloc(&local_88);
          return puVar2;
        }
      }
      return local_80;
    }
  }
  return (undefined1 *)0x0;
}

