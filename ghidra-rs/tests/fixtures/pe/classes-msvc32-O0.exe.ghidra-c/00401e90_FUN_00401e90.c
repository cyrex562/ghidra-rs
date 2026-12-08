
uint __cdecl FUN_00401e90(uint param_1)

{
  uint uVar1;
  
  if (param_1 == 0) {
    uVar1 = 0;
  }
  else if (param_1 < 0x1000) {
    uVar1 = FUN_00403800(param_1);
  }
  else {
    uVar1 = FUN_00401f50(param_1);
  }
  return uVar1;
}

