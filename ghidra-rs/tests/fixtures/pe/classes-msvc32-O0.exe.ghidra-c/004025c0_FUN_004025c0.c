
void __cdecl FUN_004025c0(undefined4 param_1,undefined4 param_2,undefined1 param_3)

{
  void *pvVar1;
  int iVar2;
  size_t sVar3;
  undefined4 *puVar4;
  
  pvVar1 = (void *)FUN_004025b0(&param_1);
  iVar2 = FUN_004025b0(&param_2);
  sVar3 = iVar2 - (int)pvVar1;
  FUN_00401e80();
  puVar4 = (undefined4 *)FUN_004021d0(&param_3);
  FUN_00402650(pvVar1,*puVar4,sVar3);
  return;
}

