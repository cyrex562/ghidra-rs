
uint __cdecl FUN_00401f50(uint param_1)

{
  code *pcVar1;
  int iVar2;
  uint uVar3;
  
  if (param_1 + 0x23 <= param_1) {
    FUN_00403c90();
  }
  iVar2 = FUN_00403800(param_1 + 0x23);
  if (iVar2 == 0) {
    pcVar1 = (code *)swi(0x29);
    (*pcVar1)();
  }
  uVar3 = iVar2 + 0x23U & 0xffffffe0;
  *(int *)(uVar3 - 4) = iVar2;
  return uVar3;
}

