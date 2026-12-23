
int __cdecl
__getmainargs(int *param_1,char ***param_2,char ***param_3,int param_4,_startupinfo *param_5)

{
  int *piVar1;
  undefined8 *puVar2;
  
  _initialize_narrow_environment();
  _configure_narrow_argv(2 - (uint)(param_4 == 0));
  piVar1 = (int *)__p___argc();
  *param_1 = *piVar1;
  puVar2 = (undefined8 *)__p___argv();
  *param_2 = (char **)*puVar2;
  puVar2 = (undefined8 *)__p__environ();
  *param_3 = (char **)*puVar2;
  _set_new_mode(param_5->newmode);
  return 0;
}

