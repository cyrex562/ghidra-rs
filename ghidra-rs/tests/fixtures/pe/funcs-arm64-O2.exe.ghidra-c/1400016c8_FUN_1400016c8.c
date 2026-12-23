
undefined8
FUN_1400016c8(undefined4 *param_1,undefined8 *param_2,undefined8 *param_3,int param_4,
             undefined4 *param_5)

{
  undefined4 *puVar1;
  undefined8 *puVar2;
  undefined4 uVar3;
  
  _initialize_narrow_environment();
  uVar3 = 1;
  if (param_4 != 0) {
    uVar3 = 2;
  }
  _configure_narrow_argv(uVar3);
  puVar1 = (undefined4 *)__p___argc();
  *param_1 = *puVar1;
  puVar2 = (undefined8 *)__p___argv();
  *param_2 = *puVar2;
  puVar2 = (undefined8 *)__p__environ();
  uVar3 = *param_5;
  *param_3 = *puVar2;
  _set_new_mode(uVar3);
  return 0;
}

