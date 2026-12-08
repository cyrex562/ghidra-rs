
int FUN_1400018c0(int param_1)

{
  char cVar1;
  int iVar2;
  int *piVar3;
  int local_38;
  int local_30 [2];
  int local_28 [2];
  int local_20 [2];
  undefined4 local_18 [6];
  
  FUN_140003670(local_20,param_1,2);
  FUN_140003670(local_28,3,param_1 + 4);
  FUN_140003ce0(local_20,local_30,local_28);
  iVar2 = FUN_140003ca0(local_30,0);
  local_38 = FUN_140003ca0(local_30,1);
  local_38 = iVar2 * 10 + local_38;
  piVar3 = FUN_140003670(local_18,param_1 + 3,param_1 + 6);
  cVar1 = FUN_140003c20(local_30,piVar3);
  if (cVar1 != '\0') {
    local_38 = local_38 + 1000;
  }
  return local_38;
}

