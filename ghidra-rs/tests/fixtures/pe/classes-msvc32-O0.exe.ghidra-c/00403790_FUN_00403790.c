
void __cdecl FUN_00403790(int *param_1,int *param_2)

{
  int iVar1;
  code *pcVar2;
  uint uVar3;
  
  *param_2 = *param_2 + 0x23;
  iVar1 = *(int *)(*param_1 + -4);
  uVar3 = *param_1 - iVar1;
  if ((uVar3 < 4) || (0x23 < uVar3)) {
    pcVar2 = (code *)swi(0x29);
    (*pcVar2)();
  }
  *param_1 = iVar1;
  return;
}

