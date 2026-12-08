
int FUN_140005010(longlong *param_1)

{
  int iVar1;
  int iVar2;
  
  iVar1 = (**(code **)(*param_1 + 8))(param_1);
  iVar2 = (**(code **)(param_1[3] + 8))(param_1 + 3);
  return iVar1 + iVar2;
}

