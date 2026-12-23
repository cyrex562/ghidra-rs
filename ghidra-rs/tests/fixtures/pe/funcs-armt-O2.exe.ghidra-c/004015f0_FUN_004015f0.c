
undefined4
FUN_004015f0(undefined4 *param_1,undefined4 *param_2,undefined4 *param_3,int param_4,
            undefined4 *param_5)

{
  undefined4 uVar1;
  undefined4 *puVar2;
  
  initialize_narrow_environment();
  uVar1 = 2;
  if (param_4 == 0) {
    uVar1 = 1;
  }
  configure_narrow_argv(uVar1);
  puVar2 = (undefined4 *)__p___argc();
  *param_1 = *puVar2;
  puVar2 = (undefined4 *)__p___argv();
  *param_2 = *puVar2;
  puVar2 = (undefined4 *)__p__environ();
  uVar1 = *param_5;
  *param_3 = *puVar2;
  set_new_mode(uVar1);
  return 0;
}

