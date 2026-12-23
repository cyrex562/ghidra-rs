
int __getmainargs(int *param_1,char ***param_2,char ***param_3,int param_4,_startupinfo *param_5)

{
  int iVar1;
  int *piVar2;
  undefined8 *puVar3;
  undefined4 uVar4;
  
  _initialize_narrow_environment();
  uVar4 = 1;
  if (param_4 != 0) {
    uVar4 = 2;
  }
  _configure_narrow_argv(uVar4);
  piVar2 = (int *)__p___argc();
  *param_1 = *piVar2;
  puVar3 = (undefined8 *)__p___argv();
  *param_2 = (char **)*puVar3;
  puVar3 = (undefined8 *)__p__environ();
  iVar1 = param_5->newmode;
  *param_3 = (char **)*puVar3;
  _set_new_mode(iVar1);
  return 0;
}

