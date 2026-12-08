
void __cdecl FUN_00402200(char *param_1)

{
  char cVar1;
  char *pcVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  
  pcVar2 = param_1;
  do {
    cVar1 = *pcVar2;
    pcVar2 = pcVar2 + 1;
  } while (cVar1 != '\0');
  uVar5 = 0;
  uVar4 = (uint)((int)pcVar2 - (int)(param_1 + 1)) >> 1;
  if (uVar4 != 0) {
    do {
      cVar1 = param_1[uVar5];
      iVar3 = ((int)pcVar2 - (int)(param_1 + 1)) - uVar5;
      param_1[uVar5] = param_1[iVar3 + -1];
      uVar5 = uVar5 + 1;
      param_1[iVar3 + -1] = cVar1;
    } while (uVar5 < uVar4);
  }
  return;
}

