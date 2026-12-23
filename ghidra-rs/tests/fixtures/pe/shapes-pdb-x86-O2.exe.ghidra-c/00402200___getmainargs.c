
int __cdecl
__getmainargs(int *param_1,char ***param_2,char ***param_3,int param_4,_startupinfo *param_5)

{
  int *piVar1;
  undefined4 *puVar2;
  
  __initialize_narrow_environment();
  __configure_narrow_argv(2 - (uint)(param_4 == 0));
  piVar1 = (int *)___p___argc();
  *param_1 = *piVar1;
  puVar2 = (undefined4 *)___p___argv();
  *param_2 = (char **)*puVar2;
  puVar2 = (undefined4 *)___p__environ();
  *param_3 = (char **)*puVar2;
  __set_new_mode(param_5->newmode);
  return 0;
}

