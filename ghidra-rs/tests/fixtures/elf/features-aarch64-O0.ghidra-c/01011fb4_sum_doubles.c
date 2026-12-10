
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined1  [16]
sum_doubles(undefined4 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
           undefined8 param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  long lVar1;
  undefined1 auVar2 [16];
  undefined1 auStack_b0 [8];
  undefined8 local_a8;
  undefined8 local_a0;
  undefined8 local_98;
  undefined8 local_90;
  undefined8 local_88;
  undefined8 local_80;
  undefined8 local_78;
  undefined1 *local_70;
  undefined1 **ppuStack_68;
  undefined1 *local_60;
  undefined8 uStack_58;
  
  lVar1 = ___stack_chk_guard;
  ppuStack_68 = &local_70;
  local_60 = auStack_b0;
  uStack_58 = 0xffffff80ffffffc8;
  local_a8 = param_2;
  local_a0 = param_3;
  local_98 = param_4;
  local_90 = param_5;
  local_88 = param_6;
  local_80 = param_7;
  local_78 = param_8;
  local_70 = (undefined1 *)register0x00000008;
  auVar2._0_8_ = vsum_doubles(param_1,&local_70);
  if (___stack_chk_guard - lVar1 != 0) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail(___stack_chk_guard - lVar1);
  }
  auVar2._8_8_ = 0;
  return auVar2;
}

