
int __cdecl FUN_004017e0(int param_1)

{
  char cVar1;
  int iVar2;
  int *piVar3;
  undefined1 local_28 [8];
  undefined1 local_20 [8];
  int local_18 [2];
  undefined1 local_10 [8];
  int local_8;
  
  FUN_00402e30(local_20,param_1,2);
  FUN_00402e30(local_18,3,param_1 + 4);
  FUN_00403500(local_20,local_10,local_18);
  iVar2 = FUN_004034d0(local_10,0);
  local_8 = FUN_004034d0(local_10,1);
  local_8 = iVar2 * 10 + local_8;
  piVar3 = FUN_00402e30(local_28,param_1 + 3,param_1 + 6);
  cVar1 = FUN_00403470(local_10,piVar3);
  if (cVar1 != '\0') {
    local_8 = local_8 + 1000;
  }
  return local_8;
}

