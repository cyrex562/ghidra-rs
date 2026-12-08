
int __fastcall FUN_004044c0(int *param_1)

{
  int iVar1;
  int iVar2;
  
  iVar1 = (**(code **)(*param_1 + 4))();
  iVar2 = (**(code **)(param_1[4] + 4))();
  return iVar2 + iVar1;
}

